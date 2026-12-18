use super::*;

#[test]
fn client_peer_idle_watchdog_disconnects_after_6s_and_three_pings() {
    let (clock, now) = mutable_clock();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let handle = mock.clone();
    let mut client = ClientSession::with_parts(
        cfg(vec![]),
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        clock,
    )
    .expect("with_parts");
    client.handshake().expect("handshake");
    assert_eq!(client.peer_idle_timeout_us(), CLIENT_PEER_IDLE_TIMEOUT_US);
    assert_eq!(client.state(), SessionState::Streaming);

    // 锚定探测泵：t=0 不发 ping
    client.pump_probes(0).expect("anchor");
    assert_eq!(client.state(), SessionState::Streaming);

    // 仅跳过时间到 6s 但未发满 3 个 ping（仅发出 1 个）：不触发误断
    *now.lock().unwrap() = 6_000_000;
    client.pump_probes(6_000_000).expect("1st ping at 6s");
    assert_eq!(client.state(), SessionState::Streaming);

    // 再发第 2 个 ping（t=7s）：仍 < 3 个，不触发
    *now.lock().unwrap() = 7_000_000;
    client.pump_probes(7_000_000).expect("2nd ping at 7s");
    assert_eq!(client.state(), SessionState::Streaming);

    // 第 3 个 ping（t=8s）且失活 >= 6s：主动转 Reconnecting
    *now.lock().unwrap() = 8_000_000;
    client.pump_probes(8_000_000).expect("3rd ping at 8s");
    assert_eq!(client.state(), SessionState::Reconnecting);
    assert_eq!(client.reconnect_stats().disconnects, 1);

    // 验证至少发出 3 条 ProbePing
    let pings = handle
        .reliable_decoded()
        .into_iter()
        .filter(|m| matches!(m, ControlMessage::ProbePing { .. }))
        .count();
    assert_eq!(pings, 3);
    client.close(ByeReason::Normal).expect("close");
}

#[test]
fn client_static_screen_survives_with_1s_probe_pong() {
    let (clock, now) = mutable_clock();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let mut handle = mock.clone();
    let mut client = ClientSession::with_parts(
        cfg(vec![]),
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        clock,
    )
    .expect("with_parts");
    client.handshake().expect("handshake");

    // 静屏（零视频 datagram），每 1s 发 ProbePing 且收到 ProbePong，持续 15s 不误杀
    client.pump_probes(0).expect("anchor");
    for sec in 1..=15u64 {
        let t = sec * 1_000_000;
        *now.lock().unwrap() = t as u32;
        client.pump_probes(t).expect("pump ping");
        assert_eq!(client.state(), SessionState::Streaming);

        let pong_t = t + 10_000;
        *now.lock().unwrap() = pong_t as u32;
        handle.deliver_reliable(&ControlMessage::ProbePong {
            probe_id: sec as u32,
            echoed_clock_us: t,
            responder_clock_us: t + 5_000,
        });
        client
            .tick(Duration::ZERO, Instant::now())
            .expect("tick recv pong");
        assert_eq!(client.state(), SessionState::Streaming);
        assert_eq!(client.idle_since_last_peer_rx_us(pong_t), 0);
    }

    // 随后彻底断网：1s..5s 期间（idle < 6s）保持 Streaming；满 6s 且 >=3 ping 立即转 Reconnecting
    let last_rx = 15_010_000u64;
    for step in 1..=5u64 {
        let t = last_rx + step * 1_000_000;
        *now.lock().unwrap() = t as u32;
        client.pump_probes(t).expect("pump during outage");
        assert_eq!(client.state(), SessionState::Streaming);
    }
    let before_6s = last_rx + CLIENT_PEER_IDLE_TIMEOUT_US - 1;
    *now.lock().unwrap() = before_6s as u32;
    client.pump_probes(before_6s).expect("just before 6s");
    assert_eq!(client.state(), SessionState::Streaming);

    let at_6s = last_rx + CLIENT_PEER_IDLE_TIMEOUT_US;
    *now.lock().unwrap() = at_6s as u32;
    client.pump_probes(at_6s).expect("at 6s");
    assert_eq!(client.state(), SessionState::Reconnecting);
    client.close(ByeReason::Normal).expect("close");
}

#[test]
fn client_fast_probe_disconnects_at_2s_and_clears_on_peer_packet() {
    // 场景 A：切网触发快检后 2s 内无任何对端包 → 立即转 Reconnecting
    let (clock, now) = mutable_clock();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let handle = mock.clone();
    let mut client = ClientSession::with_parts(
        cfg(vec![]),
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        clock,
    )
    .expect("with_parts");
    client.handshake().expect("handshake");

    *now.lock().unwrap() = 1_000_000;
    client
        .trigger_fast_probe(1_000_000)
        .expect("trigger_fast_probe");
    assert!(
        handle
            .reliable_decoded()
            .iter()
            .any(|m| matches!(m, ControlMessage::ProbePing { .. })),
        "trigger_fast_probe 必须立刻发送一条 ProbePing"
    );

    // 2s - 1µs 仍保持 Streaming
    let just_before = 1_000_000 + CLIENT_FAST_PROBE_TIMEOUT_US - 1;
    *now.lock().unwrap() = just_before as u32;
    client.pump_probes(just_before).expect("before 2s");
    assert_eq!(client.state(), SessionState::Streaming);

    // 恰好 2s 转入 Reconnecting
    let at_2s = 1_000_000 + CLIENT_FAST_PROBE_TIMEOUT_US;
    *now.lock().unwrap() = at_2s as u32;
    client.pump_probes(at_2s).expect("at 2s");
    assert_eq!(client.state(), SessionState::Reconnecting);
    client.close(ByeReason::Normal).expect("close");

    // 场景 B：触发快检后在 2s 内收到对端包 → 清除快检状态，2s 后不断链
    let (clock2, now2) = mutable_clock();
    let mut mock2 = MockTransport::new();
    mock2.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let mut handle2 = mock2.clone();
    let mut client2 = ClientSession::with_parts(
        cfg(vec![]),
        Box::new(mock2),
        fake_decoder(0),
        fake_renderer(),
        clock2,
    )
    .expect("with_parts");
    client2.handshake().expect("handshake");

    *now2.lock().unwrap() = 2_000_000;
    client2
        .trigger_fast_probe(2_000_000)
        .expect("trigger_fast_probe 2");
    *now2.lock().unwrap() = 2_500_000;
    handle2.deliver_reliable(&ControlMessage::ProbePong {
        probe_id: FAST_PROBE_ID_BASE,
        echoed_clock_us: 2_000_000,
        responder_clock_us: 2_250_000,
    });
    client2
        .tick(Duration::ZERO, Instant::now())
        .expect("tick clears fast probe");

    let after_2s = 2_000_000 + CLIENT_FAST_PROBE_TIMEOUT_US + 500_000;
    *now2.lock().unwrap() = after_2s as u32;
    client2.pump_probes(after_2s).expect("after 2s still alive");
    assert_eq!(client2.state(), SessionState::Streaming);
    client2.close(ByeReason::Normal).expect("close");
}

#[test]
fn client_media_paused_drops_video_and_skips_watchdog_then_replace_pipeline_resumes() {
    let (clock, now) = mutable_clock();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let mut handle = mock.clone();
    let mut client = ClientSession::with_parts(
        cfg(vec![]),
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        clock,
    )
    .expect("with_parts");
    client.handshake().expect("handshake");
    let gen0 = client.pipeline_generation();
    assert!(!client.is_media_paused());

    // 开启纯工具态暂停
    client.set_media_paused(true);
    assert!(client.is_media_paused());

    // 推送损坏/旧版被控端的视频媒体数据报（首字节 0x52）且推进超过 StallWatchdog 500ms 阈值：
    // 必须静默丢弃（不报错、不送入管线解码）、不触发 StallWatchdog IDR，同时刷新 last_peer_rx_us。
    *now.lock().unwrap() = 1_500_000;
    handle.deliver(NetEvent::Datagram(vec![
        MEDIA_DATAGRAM_FIRST_BYTE,
        0x00,
        0x01,
    ]));
    let r = client
        .tick(Duration::ZERO, Instant::now())
        .expect("media_paused must silently drop media datagram");
    assert_eq!(r.datagrams_pushed, 0);
    assert_eq!(r.idr_requests_sent, 0);
    assert_eq!(client.idr_requests_sent(), 0);
    assert_eq!(client.watchdog_fires(), 0);
    assert_eq!(client.pipeline().displayed(), 0);
    assert_eq!(client.idle_since_last_peer_rx_us(1_500_000), 0);

    // 原地热升级管线并解除暂停、显式请求一次 IDR
    let upgraded = ControllerPipeline::with_backends(pcfg(), fake_decoder(0), fake_renderer())
        .expect("upgraded pipeline");
    client.replace_pipeline(upgraded).expect("replace_pipeline");
    assert_eq!(client.pipeline_generation(), gen0 + 1);
    assert_eq!(client.state(), SessionState::Streaming);

    client.set_media_paused(false);
    assert!(!client.is_media_paused());
    client.request_idr_now().expect("request_idr_now");
    assert_eq!(client.idr_requests_sent(), 1);
    assert!(
        handle.reliable_decoded().iter().any(|m| matches!(
            m,
            ControlMessage::IdrRequest {
                reason: IdrReason::ReconnectRecovery
            }
        )),
        "request_idr_now 必须发出 IdrRequest(ReconnectRecovery)"
    );

    // 恢复后送入合法 IDR 帧应正常解码上屏
    *now.lock().unwrap() = 1_550_000;
    let payload = vec![0xAB; 64];
    let dgs = split_frame(
        FrameSeq(10),
        FrameKind::Idr,
        Timestamp(1_540_000),
        Timestamp(1_545_000),
        0,
        &payload,
        MAX_PAYLOAD,
    );
    for d in dgs {
        handle.deliver(NetEvent::Datagram(d));
    }
    let r2 = client
        .tick(Duration::ZERO, Instant::now())
        .expect("tick after upgrade");
    assert!(r2.datagrams_pushed > 0);
    assert_eq!(r2.frames_displayed_delta, 1);
    assert_eq!(client.pipeline().displayed(), 1);
    client.close(ByeReason::Normal).expect("close");
}

#[test]
fn client_reset_activity_clock_restores_6s_watchdog_after_clock_zeroing() {
    let (clock, now) = mutable_clock();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let mut client = ClientSession::with_parts(
        cfg(vec![]),
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        clock,
    )
    .expect("with_parts");
    client.handshake().expect("handshake");

    // 模拟会话运行至旧纪元高时间戳（约 70 分钟），随后收到 Bye(Refresh) 并在旧纪元时间戳下完成 Rebuilt。
    let old_epoch_us = 4_200_000_000u64;
    *now.lock().unwrap() = old_epoch_us as u32;
    client.on_bye_refresh(old_epoch_us).expect("on_bye_refresh");

    let mut mock2 = MockTransport::new();
    mock2.deliver_reliable(&ControlMessage::Welcome(proto::Welcome {
        session_id: 8,
        granted: req(),
        auth_status: proto::AuthStatus::Ok,
        host_flags: HostFlags(HostFlags::CLOCK_EPOCH_RESET),
    }));
    let mut slot = Some(mock2);
    client.set_connect_factory(Box::new(move || {
        Ok(Box::new(slot.take().expect("rebuild transport")))
    }));
    client.set_pipeline_factory(Box::new(|| {
        ControllerPipeline::with_backends(pcfg(), fake_decoder(0), fake_renderer())
    }));
    assert_eq!(
        client.tick_reconnect(old_epoch_us).expect("connect"),
        ReconnectOutcome::Connecting
    );
    assert_eq!(
        client.tick_reconnect(old_epoch_us).expect("rebuilt"),
        ReconnectOutcome::Rebuilt
    );
    assert_eq!(client.state(), SessionState::Streaming);

    // 驱动器随即将时钟重锚归零并调用 reset_activity_clock(0)。
    *now.lock().unwrap() = 0;
    client.reset_activity_clock(0);
    assert_eq!(client.idle_since_last_peer_rx_us(0), 0);

    // 新纪元下静默断链：0..5s 保持 Streaming，满 6s 且发出 >=3 个 ProbePing 立即转 Reconnecting。
    client.pump_probes(0).expect("anchor new epoch");
    for sec in 1..=5u64 {
        let t = sec * 1_000_000;
        *now.lock().unwrap() = t as u32;
        client.pump_probes(t).expect("pump before 6s");
        assert_eq!(client.state(), SessionState::Streaming);
    }
    *now.lock().unwrap() = CLIENT_PEER_IDLE_TIMEOUT_US as u32;
    client
        .pump_probes(CLIENT_PEER_IDLE_TIMEOUT_US)
        .expect("pump at 6s");
    assert_eq!(
        client.state(),
        SessionState::Reconnecting,
        "reset_activity_clock 归零后 6s 看门狗必须在 6s 准确触发"
    );
    client.close(ByeReason::Normal).expect("close");
}

#[test]
fn client_fast_probe_near_u32_max_boundary_still_fires_at_2s() {
    // 场景 A：32 位回绕钟在 u32::MAX - 500ms 武装快检，跨过 u32::MAX 回绕后满 2s 必须触发断链。
    let (clock, now) = mutable_clock();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let mut client = ClientSession::with_parts(
        cfg(vec![]),
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        clock,
    )
    .expect("with_parts");
    client.handshake().expect("handshake");

    let armed = u64::from(u32::MAX) - 500_000;
    *now.lock().unwrap() = armed as u32;
    client
        .trigger_fast_probe(armed)
        .expect("trigger_fast_probe near u32::MAX");

    // u32::MAX 处仅过去 500ms：不应误断
    *now.lock().unwrap() = u32::MAX;
    client
        .pump_probes(u64::from(u32::MAX))
        .expect("at u32::MAX (500ms)");
    assert_eq!(client.state(), SessionState::Streaming);

    // 回绕到 1_499_998（elapsed = 1_999_999µs）：仍保持 Streaming
    let just_before_wrap = (armed as u32).wrapping_add(CLIENT_FAST_PROBE_TIMEOUT_US as u32 - 1);
    *now.lock().unwrap() = just_before_wrap;
    client
        .pump_probes(u64::from(just_before_wrap))
        .expect("just before 2s across wrap");
    assert_eq!(client.state(), SessionState::Streaming);

    // 回绕到 1_499_999（elapsed = 2_000_000µs）：立即转 Reconnecting
    let at_2s_wrap = (armed as u32).wrapping_add(CLIENT_FAST_PROBE_TIMEOUT_US as u32);
    *now.lock().unwrap() = at_2s_wrap;
    client
        .pump_probes(u64::from(at_2s_wrap))
        .expect("at 2s across wrap");
    assert_eq!(
        client.state(),
        SessionState::Reconnecting,
        "回绕边界 2s 快检必须触发 Reconnecting"
    );
    client.close(ByeReason::Normal).expect("close");

    // 场景 B：饱和 32 位钟卡死在 u32::MAX 时，单调墙钟兜底同样保证 2s 快检 100% 生效。
    let (clock2, now2) = mutable_clock();
    let mut mock2 = MockTransport::new();
    mock2.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let mut client2 = ClientSession::with_parts(
        cfg(vec![]),
        Box::new(mock2),
        fake_decoder(0),
        fake_renderer(),
        clock2,
    )
    .expect("with_parts");
    client2.handshake().expect("handshake");

    *now2.lock().unwrap() = armed as u32;
    client2
        .trigger_fast_probe(armed)
        .expect("trigger_fast_probe saturated");
    // 回拨单调墙钟武装点 2s，模拟饱和在 u32::MAX 后经过 2s。
    client2.fast_probe_armed_at_instant =
        Instant::now().checked_sub(Duration::from_micros(CLIENT_FAST_PROBE_TIMEOUT_US));
    *now2.lock().unwrap() = u32::MAX;
    client2
        .pump_probes(u64::from(u32::MAX))
        .expect("saturated u32::MAX 2s expiry");
    assert_eq!(
        client2.state(),
        SessionState::Reconnecting,
        "32 位会话钟饱和在 u32::MAX 时 2s 快检不得失明"
    );
    client2.close(ByeReason::Normal).expect("close");
}

#[test]
fn client_feeds_live_probe_rtt_to_idr_controller_and_falls_back_to_transport_stats() {
    use std::sync::atomic::{AtomicU32, Ordering};

    assert_eq!(effective_idr_rtt_us(None, 12_000, false), 12_000);
    assert_eq!(effective_idr_rtt_us(Some(0), 12_000, false), 12_000);
    assert_eq!(effective_idr_rtt_us(Some(180_000), 12_000, false), 180_000);
    assert_eq!(effective_idr_rtt_us(Some(20_000), 180_000, false), 180_000);
    assert_eq!(
        effective_idr_rtt_us(Some(u64::MAX), 12_000, false),
        u32::MAX
    );
    // Live transport RTT (QUIC) must prefer fresh transport_rtt_us over stale probe RTT.
    assert_eq!(effective_idr_rtt_us(Some(180_000), 15_000, true), 15_000);
    assert_eq!(effective_idr_rtt_us(Some(180_000), 0, true), 180_000);

    struct RttMockTransport {
        inner: MockTransport,
        rtt_us: Arc<AtomicU32>,
    }

    impl Transport for RttMockTransport {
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
                rtt_us: self.rtt_us.load(Ordering::Acquire),
                ..rc_net::NetStats::default()
            }
        }
    }

    // Case A: no ProbePong yet -> uses transport.stats().rtt_us (10ms -> ack_timeout=60ms,
    // so retry fires at min_retry_interval_us=100ms).
    let (clock_a, now_a) = mutable_clock();
    let mut mock_a = MockTransport::new();
    mock_a.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let handle_a = mock_a.clone();
    let mut client_a = ClientSession::with_parts(
        cfg(Vec::new()),
        Box::new(RttMockTransport {
            inner: mock_a,
            rtt_us: Arc::new(AtomicU32::new(10_000)),
        }),
        fake_decoder(0),
        fake_renderer(),
        clock_a,
    )
    .expect("with_parts a");
    client_a.handshake().expect("handshake a");
    assert_eq!(client_a.probe_snapshot().rtt_us_median, None);

    // Initial tick triggers DecoderNeedKeyframe at t=0.
    client_a.tick(Duration::ZERO, Instant::now()).expect("a t0");
    assert_eq!(client_a.idr_requests_sent(), 1);
    *now_a.lock().unwrap() = 100_001;
    client_a
        .tick(Duration::ZERO, Instant::now())
        .expect("a t100ms");
    assert_eq!(
        client_a.idr_requests_sent(),
        2,
        "without live probe RTT, fallback transport.stats().rtt_us=10ms triggers retry at 100ms"
    );
    client_a.close(ByeReason::Normal).expect("close a");
    drop(handle_a);

    // Case B: live ProbePong yields rtt_us_median=200ms while transport.stats().rtt_us stays
    // stale at 10ms -> ack_timeout=250ms, suppressing premature retry at 150ms/250ms and retrying at 250_001us.
    let (clock_b, now_b) = mutable_clock();
    let mut mock_b = MockTransport::new();
    mock_b.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let mut handle_b = mock_b.clone();
    let mut client_b = ClientSession::with_parts(
        cfg(Vec::new()),
        Box::new(RttMockTransport {
            inner: mock_b,
            rtt_us: Arc::new(AtomicU32::new(10_000)),
        }),
        fake_decoder(0),
        fake_renderer(),
        clock_b,
    )
    .expect("with_parts b");
    client_b.handshake().expect("handshake b");

    // Anchor probe clock at t=0, emit ProbePing(id=1) at t=1_000_000,
    // and deliver ProbePong at t=1_200_000us -> median RTT = 200_000us.
    client_b.pump_probes(0).expect("pump_probes anchor");
    *now_b.lock().unwrap() = 1_000_000;
    client_b.pump_probes(1_000_000).expect("pump_probes send");
    *now_b.lock().unwrap() = 1_200_000;
    handle_b.deliver_reliable(&ControlMessage::ProbePong {
        probe_id: 1,
        echoed_clock_us: 1_000_000,
        responder_clock_us: 1_100_000,
    });
    client_b
        .tick(Duration::ZERO, Instant::now())
        .expect("b t1200ms");
    assert_eq!(client_b.probe_snapshot().rtt_us_median, Some(200_000));
    let sent_at_1200ms = client_b.idr_requests_sent();
    assert_eq!(sent_at_1200ms, 1);

    // At +150ms (t=1_350ms) and +250ms (t=1_450ms): elapsed <= 250ms, must NOT retry yet.
    *now_b.lock().unwrap() = 1_350_000;
    client_b
        .tick(Duration::ZERO, Instant::now())
        .expect("b t1350ms");
    assert_eq!(client_b.idr_requests_sent(), sent_at_1200ms);
    *now_b.lock().unwrap() = 1_450_000;
    client_b
        .tick(Duration::ZERO, Instant::now())
        .expect("b t1450ms");
    assert_eq!(client_b.idr_requests_sent(), sent_at_1200ms);

    // At +250_001us (t=1_450_001us): elapsed > 200ms + 50ms -> retries once.
    *now_b.lock().unwrap() = 1_450_001;
    client_b
        .tick(Duration::ZERO, Instant::now())
        .expect("b t1450_001");
    assert_eq!(client_b.idr_requests_sent(), sent_at_1200ms + 1);
    client_b.close(ByeReason::Normal).expect("close b");
}

/// `ClientSession::peer_supports_pixel_scroll` 严格按 `Welcome.host_flags` bit2 判定：
/// 旧被控端（`HostFlags(0)`）为 `false`，新被控端（`SUPPORTS_PIXEL_SCROLL`）为 `true`。
#[test]
fn client_tracks_peer_supports_pixel_scroll_from_welcome() {
    let mut mock_legacy = MockTransport::new();
    mock_legacy.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok)); // HostFlags(0)
    let mut client_legacy = ClientSession::with_parts(
        cfg(Vec::new()),
        Box::new(mock_legacy),
        fake_decoder(0),
        fake_renderer(),
        zero_clock(),
    )
    .expect("with_parts legacy");
    assert!(!client_legacy.peer_supports_pixel_scroll());
    client_legacy.handshake().expect("handshake legacy");
    assert!(
        !client_legacy.peer_supports_pixel_scroll(),
        "旧端 Welcome 未置 bit2 时必须为 false"
    );
    client_legacy.close(ByeReason::Normal).expect("close");

    let mut mock_pixel = MockTransport::new();
    mock_pixel.deliver_reliable(&ControlMessage::Welcome(proto::Welcome {
        session_id: 7,
        granted: req(),
        auth_status: proto::AuthStatus::Ok,
        host_flags: HostFlags(HostFlags::SUPPORTS_PIXEL_SCROLL),
    }));
    let mut client_pixel = ClientSession::with_parts(
        cfg(Vec::new()),
        Box::new(mock_pixel),
        fake_decoder(0),
        fake_renderer(),
        zero_clock(),
    )
    .expect("with_parts pixel");
    client_pixel.handshake().expect("handshake pixel");
    assert!(
        client_pixel.peer_supports_pixel_scroll(),
        "新端 Welcome 置 SUPPORTS_PIXEL_SCROLL 时必须为 true"
    );
    client_pixel.close(ByeReason::Normal).expect("close");
}

/// 兼容纪律：仅当 `Welcome.host_flags.supports_controller_meta()` 为 `true` 时，
/// `ClientSession` 才发送 `ControllerMeta`；连接不支持该标志的旧被控端时绝不发送。
#[test]
fn client_sends_controller_meta_only_when_host_supports_it() {
    let meta = proto::ControllerMeta {
        device_id: "987654321".to_string(),
        device_name: "Controller Mini".to_string(),
        os: "macos".to_string(),
        mode: proto::CONTROLLER_MODE_WATCH_ONLY,
    };

    // 1) 旧被控端（仅 SUPPORTS_PIXEL_SCROLL，未置 SUPPORTS_CONTROLLER_META）：绝不发送 ControllerMeta。
    let mut mock_legacy = MockTransport::new();
    mock_legacy.deliver_reliable(&ControlMessage::Welcome(proto::Welcome {
        session_id: 7,
        granted: req(),
        auth_status: proto::AuthStatus::Ok,
        host_flags: HostFlags(HostFlags::SUPPORTS_PIXEL_SCROLL),
    }));
    let handle_legacy = mock_legacy.clone();
    let mut client_legacy = ClientSession::with_parts(
        cfg(Vec::new()),
        Box::new(mock_legacy),
        fake_decoder(0),
        fake_renderer(),
        zero_clock(),
    )
    .expect("with_parts legacy");
    client_legacy.set_controller_meta(Some(meta.clone()));
    client_legacy.handshake().expect("handshake legacy");
    assert!(!client_legacy.peer_supports_controller_meta());
    client_legacy
        .send_controller_meta(meta.clone())
        .expect("send_controller_meta on legacy must be no-op");
    assert!(
        handle_legacy
            .reliable_decoded()
            .iter()
            .all(|m| !matches!(m, ControlMessage::ControllerMeta(_))),
        "旧端未宣告 SUPPORTS_CONTROLLER_META 时不得发送 ControllerMeta"
    );
    client_legacy.close(ByeReason::Normal).expect("close");

    // 2) 新被控端（置 SUPPORTS_CONTROLLER_META）：握手后自动发送，且 mid-session 更新也会发送。
    let mut mock_new = MockTransport::new();
    mock_new.deliver_reliable(&ControlMessage::Welcome(proto::Welcome {
        session_id: 7,
        granted: req(),
        auth_status: proto::AuthStatus::Ok,
        host_flags: HostFlags(
            HostFlags::SUPPORTS_PIXEL_SCROLL | HostFlags::SUPPORTS_CONTROLLER_META,
        ),
    }));
    let handle_new = mock_new.clone();
    let mut client_new = ClientSession::with_parts(
        cfg(Vec::new()),
        Box::new(mock_new),
        fake_decoder(0),
        fake_renderer(),
        zero_clock(),
    )
    .expect("with_parts new");
    client_new.set_controller_meta(Some(meta.clone()));
    client_new.handshake().expect("handshake new");
    assert!(client_new.peer_supports_controller_meta());

    let updated_meta = proto::ControllerMeta {
        mode: proto::CONTROLLER_MODE_REMOTE_CONTROL,
        ..meta.clone()
    };
    client_new
        .send_controller_meta(updated_meta.clone())
        .expect("send updated ControllerMeta");

    let sent_metas: Vec<proto::ControllerMeta> = handle_new
        .reliable_decoded()
        .into_iter()
        .filter_map(|m| match m {
            ControlMessage::ControllerMeta(cm) => Some(cm),
            _ => None,
        })
        .collect();
    assert_eq!(sent_metas, vec![meta, updated_meta]);
    client_new.close(ByeReason::Normal).expect("close");
}

#[test]
fn bye_preempted_stops_immediately_without_entering_reconnecting() {
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&ControlMessage::Welcome(proto::Welcome {
        session_id: 7,
        granted: req(),
        auth_status: proto::AuthStatus::Ok,
        host_flags: HostFlags(0),
    }));
    let mut handle = mock.clone();
    let mut client = ClientSession::with_parts(
        cfg(Vec::new()),
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        zero_clock(),
    )
    .expect("with_parts");
    client.handshake().expect("handshake");
    assert_eq!(client.state(), SessionState::Streaming);

    // 同批下发 Bye(Preempted) 与 Disconnected，必须直接进入 Closed 且绝不进入 Reconnecting。
    handle.deliver_reliable(&ControlMessage::Bye {
        reason: ByeReason::Preempted,
    });
    handle.deliver(NetEvent::Disconnected {
        reason: "peer closed after preempt".into(),
    });

    let report = client.tick(Duration::ZERO, Instant::now()).expect("tick");
    assert_eq!(
        report.closed,
        Some(StopReason::ByeReceived(ByeReason::Preempted))
    );
    assert_eq!(client.state(), SessionState::Closed);
    assert_eq!(
        client.closed_reason(),
        Some(&StopReason::ByeReceived(ByeReason::Preempted))
    );
}

#[test]
fn welcome_busy_controlled_sets_flag_and_rejects_handshake() {
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&ControlMessage::Welcome(proto::Welcome {
        session_id: 7,
        granted: req(),
        auth_status: proto::AuthStatus::Rejected,
        host_flags: HostFlags(HostFlags::BUSY_CONTROLLED),
    }));
    let mut client = ClientSession::with_parts(
        cfg(Vec::new()),
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        zero_clock(),
    )
    .expect("with_parts");
    let err = client
        .handshake()
        .expect_err("HostBusyControlled Welcome must fail handshake");
    assert!(
        err.to_string().contains("HostBusyControlled"),
        "err should expose HostBusyControlled: {err}"
    );
    assert!(client.handshake_busy_controlled());
    assert_eq!(client.state(), SessionState::Closed);
    assert!(matches!(
        client.closed_reason(),
        Some(StopReason::Disconnected(s)) if s.contains("HostBusyControlled")
    ));
}

#[test]
fn reconnect_welcome_busy_controlled_sets_flag_and_stops_immediately() {
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&ControlMessage::Welcome(proto::Welcome {
        session_id: 7,
        granted: req(),
        auth_status: proto::AuthStatus::Ok,
        host_flags: HostFlags(0),
    }));
    let mut handle = mock.clone();
    let mut client = ClientSession::with_parts(
        cfg(Vec::new()),
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        zero_clock(),
    )
    .expect("with_parts");
    client.handshake().expect("handshake");

    // 安装重连传输工厂：新连接收到 ReconnectRequest 后直接回 Welcome{Rejected, BUSY_CONTROLLED}。
    let mut reconn_mock = MockTransport::new();
    reconn_mock.deliver_reliable(&ControlMessage::Welcome(proto::Welcome {
        session_id: 7,
        granted: req(),
        auth_status: proto::AuthStatus::Rejected,
        host_flags: HostFlags(HostFlags::BUSY_CONTROLLED),
    }));
    let reconn_handle = reconn_mock.clone();
    let slot = Arc::new(std::sync::Mutex::new(Some(
        Box::new(reconn_mock) as Box<dyn Transport>
    )));
    client.set_connect_factory(Box::new(move || {
        slot.lock()
            .unwrap()
            .take()
            .ok_or_else(|| Error::Network("no second reconnect transport".into()))
    }));
    client.set_pipeline_factory(Box::new(|| {
        rc_pipeline::ControllerPipeline::with_backends(
            PipelineConfig::default(),
            fake_decoder(0),
            fake_renderer(),
        )
    }));

    handle.deliver(NetEvent::Disconnected {
        reason: "transient drop".into(),
    });
    let tick_rep = client.tick(Duration::ZERO, Instant::now()).expect("tick");
    assert!(tick_rep.closed.is_none());
    assert_eq!(client.state(), SessionState::Reconnecting);

    // 第 1 拍重连：发送 ReconnectRequest；第 2 拍收到 Welcome{Rejected, BUSY_CONTROLLED} 即刻停机。
    let out1 = client.tick_reconnect(500_000).expect("connect attempt");
    assert_eq!(out1, ReconnectOutcome::Connecting);
    assert!(matches!(
        reconn_handle.reliable_decoded().as_slice(),
        [ControlMessage::ReconnectRequest {
            session_id: 7,
            resume: true
        }]
    ));
    let err = client
        .tick_reconnect(500_000)
        .expect_err("HostBusyControlled during reconnect must fail immediately");
    assert!(
        err.to_string().contains("HostBusyControlled"),
        "err should expose HostBusyControlled: {err}"
    );
    assert!(client.handshake_busy_controlled());
    assert_eq!(client.state(), SessionState::Closed);
    assert!(matches!(
        client.closed_reason(),
        Some(StopReason::Disconnected(s)) if s.contains("HostBusyControlled")
    ));
    assert_eq!(client.reconnect_stats().reconnect_attempts, 1);
}

#[test]
fn settle_bw_respects_manual_bitrate_cap_and_does_not_overwrite() {
    let (clock, now) = mutable_clock();
    let mut mock = MockTransport::new();
    let high_negotiated = SessionParams {
        bitrate_bps: 80_000_000,
        ..req()
    };
    mock.deliver_reliable(&welcome_msg(7, high_negotiated, proto::AuthStatus::Ok));
    let handle = mock.clone();
    let mut client = ClientSession::with_parts(
        ClientSessionConfig {
            requested: high_negotiated,
            ..cfg(vec![])
        },
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        clock,
    )
    .expect("with_parts");
    client.handshake().expect("handshake");

    // 控制端随后切入 Manual/auto 目标 16 Mbps，并发起 BwProbe。
    client.set_manual_bitrate_cap(16_000_000);
    client.start_bw_probe(0).expect("start_bw_probe");

    // 模拟主机回传高估速（100 Mbps）：256 块（每块 1024B，span ≈ 20ms -> ~100 Mbps）。
    let chunks = crate::probe::bw_probe_chunks(1, crate::probe::BW_PROBE_MAX_TOTAL_BYTES).unwrap();
    for (idx, c) in chunks.iter().enumerate() {
        *now.lock().unwrap() = u32::try_from(idx as u64 * 80).unwrap();
        let t_us = *now.lock().unwrap();
        client.on_bw_datagram(c, u64::from(t_us)).expect("bw chunk");
    }

    // `initial_bitrate_bps` 记录被 16M 钳制，且绝不额外发出高于或等于 16M 的 SetBitrate(Probe)。
    assert_eq!(
        client.probe_snapshot().initial_bitrate_bps,
        Some(16_000_000)
    );
    let sent_probe = handle.reliable_decoded().into_iter().any(|m| {
        matches!(
            m,
            ControlMessage::SetBitrate {
                reason: proto::BitrateReason::Probe,
                ..
            }
        )
    });
    assert!(
        !sent_probe,
        "manual_bitrate_cap=16M 且估速更高时绝不得发出 SetBitrate(Probe) 覆盖控制端设定"
    );

    client.close(ByeReason::Normal).expect("close");
}

#[test]
fn settle_bw_with_manual_bitrate_cap_and_lower_estimate_records_metrics_without_probe() {
    let (clock, now) = mutable_clock();
    let mut mock = MockTransport::new();
    let high_negotiated = SessionParams {
        bitrate_bps: 80_000_000,
        ..req()
    };
    mock.deliver_reliable(&welcome_msg(7, high_negotiated, proto::AuthStatus::Ok));
    let handle = mock.clone();
    let mut client = ClientSession::with_parts(
        ClientSessionConfig {
            requested: high_negotiated,
            ..cfg(vec![])
        },
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        clock,
    )
    .expect("with_parts");
    client.handshake().expect("handshake");

    // 控制端设置 manual_bitrate_cap=16M，但 BwProbe 测得较低带宽（~3.3 Mbps < 16M）。
    client.set_manual_bitrate_cap(16_000_000);
    client.start_bw_probe(0).expect("start_bw_probe");

    let chunks = crate::probe::bw_probe_chunks(1, crate::probe::BW_PROBE_MAX_TOTAL_BYTES).unwrap();
    for (idx, c) in chunks.iter().enumerate() {
        *now.lock().unwrap() = u32::try_from(idx as u64 * 2500).unwrap();
        let t_us = *now.lock().unwrap();
        client.on_bw_datagram(c, u64::from(t_us)).expect("bw chunk");
    }

    let snap = client.probe_snapshot();
    let est = snap.bw_estimate_bps.expect("仍应记录 bw_estimate_bps");
    let init = snap
        .initial_bitrate_bps
        .expect("仍应记录 initial_bitrate_bps");
    assert_eq!(
        Some(init),
        crate::probe::initial_bitrate_from(Some(est), 16_000_000)
    );
    assert!(init < 16_000_000, "低估速应低于手动上限 ({init})");

    let sent_probe = handle.reliable_decoded().into_iter().any(|m| {
        matches!(
            m,
            ControlMessage::SetBitrate {
                reason: proto::BitrateReason::Probe,
                ..
            }
        )
    });
    assert!(
        !sent_probe,
        "manual_bitrate_cap 已设置时即便估速更低也绝不得绕过控制端下发 SetBitrate(Probe)"
    );

    client.close(ByeReason::Normal).expect("close");
}

#[test]
fn resumed_session_preserves_manual_bitrate_cap_across_bw_probe() {
    let (clock, now) = mutable_clock();
    let mut initial = MockTransport::new();
    let high_negotiated = SessionParams {
        bitrate_bps: 80_000_000,
        ..req()
    };
    initial.deliver_reliable(&welcome_msg(7, high_negotiated, proto::AuthStatus::Ok));
    let mut client = ClientSession::with_parts(
        ClientSessionConfig {
            requested: high_negotiated,
            ..cfg(vec![])
        },
        Box::new(initial),
        fake_decoder(0),
        fake_renderer(),
        clock,
    )
    .expect("with_parts");
    client.handshake().expect("handshake");
    client.set_manual_bitrate_cap(16_000_000);

    // 断线后经 Resume 重连恢复会话。
    let (factory, handles, _calls) = scripted_connect_factory(
        0,
        vec![ControlMessage::Welcome(proto::Welcome {
            session_id: 7,
            granted: high_negotiated,
            auth_status: proto::AuthStatus::Ok,
            host_flags: HostFlags(HostFlags::RESUME_ACCEPTED),
        })],
    );
    client.set_connect_factory(factory);

    client.on_disconnected(100);
    assert!(matches!(
        client.tick_reconnect(600_000).expect("dial"),
        ReconnectOutcome::Connecting
    ));
    assert!(matches!(
        client.tick_reconnect(600_100).expect("resume"),
        ReconnectOutcome::Resumed
    ));
    let resumed_handle = handles.lock().unwrap()[0].clone();

    // Resume 重置了 bw_probe_started，再次发起 BwProbe 且估速低于 16M 时仍不得发出 SetBitrate(Probe)。
    client
        .start_bw_probe(700_000)
        .expect("start_bw_probe after resume");
    let chunks = crate::probe::bw_probe_chunks(1, crate::probe::BW_PROBE_MAX_TOTAL_BYTES).unwrap();
    for (idx, c) in chunks.iter().enumerate() {
        *now.lock().unwrap() = u32::try_from(700_000 + idx as u64 * 2500).unwrap();
        let t_us = *now.lock().unwrap();
        client.on_bw_datagram(c, u64::from(t_us)).expect("bw chunk");
    }

    assert!(client.probe_snapshot().bw_estimate_bps.is_some());
    assert!(client.probe_snapshot().initial_bitrate_bps.is_some());
    let sent_probe = resumed_handle.reliable_decoded().into_iter().any(|m| {
        matches!(
            m,
            ControlMessage::SetBitrate {
                reason: proto::BitrateReason::Probe,
                ..
            }
        )
    });
    assert!(
        !sent_probe,
        "Resume 恢复保留 manual_bitrate_cap，重新探测结算时仍不得发出 SetBitrate(Probe)"
    );

    client.close(ByeReason::Normal).expect("close");
}

#[test]
fn client_session_fec_recovers_dropped_packet_and_preserves_frame_headers() {
    use rc_fec::FecConfig;
    use rc_net::fec_adapter::FecSender;
    use rc_proto::split_frame_with_flags;

    let (clock, now) = mutable_clock();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let mut handle = mock.clone();
    let mut client = ClientSession::with_parts(
        cfg(vec![]),
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        clock,
    )
    .expect("with_parts");
    client.handshake().expect("handshake");

    // FakeDecoder accepts synthetic frames; build a 5-packet IDR frame + 1 XOR parity packet.
    let payload = vec![0x65u8; 5_000];
    let pkts = split_frame_with_flags(
        FrameSeq(1),
        FrameKind::Idr,
        rc_proto::HeaderFlags::empty(),
        Timestamp(12_345),
        Timestamp(12_500),
        0,
        &payload,
        1088,
    );
    let mut sender = FecSender::new(FecConfig::default());
    let wire = sender.wrap_frame(FrameSeq(1), pkts, 0.03);
    assert_eq!(wire.len(), 6);

    // Deliver packets 0, 2, 3, 4 and PARITY (drop packet 1).
    for (idx, d) in wire.iter().enumerate() {
        if idx == 1 {
            continue;
        }
        handle.deliver(NetEvent::Datagram(d.clone()));
    }
    *now.lock().unwrap() = 20_000;
    client
        .tick(Duration::ZERO, std::time::Instant::now())
        .expect("tick");

    assert_eq!(
        client.pipeline().displayed(),
        1,
        "ClientSession 应通过 FEC 恢复丢失分片并解码上屏"
    );
    assert_eq!(
        client.frame_headers.get(&1).copied(),
        Some((12_345, 12_500)),
        "PARITY 包（ts=0）绝不得覆盖 frame_headers 的真实采集/编码时间戳"
    );
    assert_eq!(
        client.tracker.last_complete().map(|f| f.seq),
        Some(FrameSeq(1)),
        "FEC 恢复整帧后 DeliveryTracker 必须同步推进"
    );
    assert_eq!(
        client.fec_recovered_total(),
        1,
        "ClientSession 必须准确累计经 XOR FEC 恢复的分片总数"
    );
    assert_eq!(
        client.idr.stats().requests_sent,
        0,
        "FEC 恢复成功后不应发出冗余 IdrRequest"
    );

    client.close(ByeReason::Normal).expect("close");
}

#[test]
fn client_on_transport_path_switched_clears_stale_probe_rtt_window() {
    let (clock, now) = mutable_clock();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let mut handle = mock.clone();
    let mut client = ClientSession::with_parts(
        cfg(vec![]),
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        clock,
    )
    .expect("with_parts");
    client.handshake().expect("handshake");

    // 旧 TCP Relay 路径上记录一个 850ms 高 RTT 探测样本
    *now.lock().unwrap() = 0;
    client.pump_probes(0).expect("seed probe");
    *now.lock().unwrap() = 1_000_000;
    client.pump_probes(1_000_000).expect("send ping 1");
    let ping_id = handle
        .reliable_decoded()
        .into_iter()
        .find_map(|m| match m {
            ControlMessage::ProbePing { probe_id, .. } => Some(probe_id),
            _ => None,
        })
        .expect("probe ping sent");
    handle.deliver_reliable(&ControlMessage::ProbePong {
        probe_id: ping_id,
        echoed_clock_us: 1_000_000,
        responder_clock_us: 1_425_000,
    });
    *now.lock().unwrap() = 1_850_000;
    client
        .tick(Duration::ZERO, std::time::Instant::now())
        .expect("tick pong 1");
    assert_eq!(client.latest_probe_rtt_us(), Some(850_000));
    assert_eq!(client.probe_snapshot().rtt_us_median, Some(850_000));

    // 路径切换提交：清空旧 RTT 窗口并刷新 net_stats_cache，且保持 pongs_received 单调不归零
    client.on_transport_path_switched();
    assert_eq!(client.latest_probe_rtt_us(), None);
    assert_eq!(client.probe_snapshot().rtt_us_median, None);
    assert_eq!(client.probe_snapshot().pongs_received, 1);

    client.close(ByeReason::Normal).expect("close");
}

#[test]
fn client_static_tail_ack_backs_off_reprobe_to_2s_and_closes_raced_p_frame() {
    let (clock, now) = mutable_clock();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let mut handle = mock.clone();
    let mut client = ClientSession::with_parts(
        cfg(vec![]),
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        clock,
    )
    .expect("with_parts")
    .with_healthy_idle_stall_us(crate::watchdog::DEFAULT_STALL_US);
    client.handshake().expect("handshake");

    // 1) 送入首帧 IDR(1) 与 P(2)，携带连续 wire_seq（0 -> 1）。
    let push_frame = |handle: &mut MockTransport, seq: u64, kind: FrameKind, ws: u16, ts: u32| {
        let mut flags = rc_proto::HeaderFlags::empty();
        flags.set(rc_proto::HeaderFlags::HAS_WIRE_SEQ);
        let dgs = rc_proto::split_frame_with_wire_seq_and_stream(
            FrameSeq(seq),
            kind,
            flags,
            rc_proto::DESKTOP_STREAM_ID,
            Timestamp(ts),
            Timestamp(ts),
            0,
            Some(ws),
            &[0xAB; 64],
            MAX_PAYLOAD,
        );
        for d in dgs {
            handle.deliver(NetEvent::Datagram(d));
        }
    };
    *now.lock().unwrap() = 10_000;
    push_frame(&mut handle, 1, FrameKind::Idr, 0, 10_000);
    push_frame(&mut handle, 2, FrameKind::P, 1, 10_000);
    client
        .tick(Duration::ZERO, std::time::Instant::now())
        .expect("tick initial frames");
    assert_eq!(client.idr_requests_sent(), 0);

    // 2) 静屏 > 500ms：首轮准时触发 WatchdogStall。
    *now.lock().unwrap() = 520_000;
    client
        .tick(Duration::ZERO, std::time::Instant::now())
        .expect("tick first watchdog");
    assert_eq!(client.idr_requests_sent(), 1);
    assert_eq!(client.idr_requests_sent_by_reason(), [0, 1, 0]);

    // 3) 对端静屏抑制回发 IdrAck(2)：闭环并进入 2 s 同尾帧退避。
    *now.lock().unwrap() = 530_000;
    handle.deliver_reliable(&ControlMessage::IdrAck { frame_seq: 2 });
    client
        .tick(Duration::ZERO, std::time::Instant::now())
        .expect("tick static tail ack");
    assert_eq!(client.idr_acks_received(), 1);

    // 4) 在确认后 < 2 s 内（1.05s / 1.60s / 2.40s）即使跨过多个 500ms 窗口，不再对同一尾帧 2 重复发请求。
    for t in [1_050_000u32, 1_600_000, 2_400_000] {
        *now.lock().unwrap() = t;
        client
            .tick(Duration::ZERO, std::time::Instant::now())
            .expect("tick inside 2s backoff");
    }
    assert_eq!(
        client.idr_requests_sent(),
        1,
        "同尾帧静屏确认后 2 s 内不得重复触发 WatchdogStall"
    );

    // 5) 满 2 s 后（>= 2_530_000）恢复一次尾帧重探（绝不无限锁存）。
    *now.lock().unwrap() = 2_950_000;
    client
        .tick(Duration::ZERO, std::time::Instant::now())
        .expect("tick after 2s backoff");
    assert_eq!(client.idr_requests_sent(), 2);

    // 6) 在 IdrAck(2) 抵达之前，光标新 P 帧(3, wire_seq=2) 抢先抵达，随后 IdrAck(2) 抵达：
    //    verify_contiguous_tail_from(2) 放行闭环，不会误进 AwaitFrame(2) 超时重发！
    *now.lock().unwrap() = 2_960_000;
    push_frame(&mut handle, 3, FrameKind::P, 2, 2_960_000);
    client
        .tick(Duration::ZERO, std::time::Instant::now())
        .expect("tick raced p3");
    *now.lock().unwrap() = 2_970_000;
    handle.deliver_reliable(&ControlMessage::IdrAck { frame_seq: 2 });
    client
        .tick(Duration::ZERO, std::time::Instant::now())
        .expect("tick late static ack2");
    assert_eq!(client.idr_acks_received(), 2);
    *now.lock().unwrap() = 3_200_000;
    client
        .tick(Duration::ZERO, std::time::Instant::now())
        .expect("tick no retry after raced ack2");
    assert_eq!(
        client.idr_requests_sent(),
        2,
        "抢跑连续 P 帧 + 静屏尾帧 IdrAck(2) 必须直接闭环，绝不超时重发"
    );

    client.close(ByeReason::Normal).expect("close");
}

#[test]
fn client_healthy_low_fps_blinking_cursor_emits_zero_watchdog_idr_and_static_probes_at_2s() {
    let (clock, now) = mutable_clock();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let mut handle = mock.clone();
    let mut client = ClientSession::with_parts(
        cfg(vec![]),
        Box::new(mock),
        fake_decoder(0),
        fake_renderer(),
        clock,
    )
    .expect("with_parts");
    client.handshake().expect("handshake");

    let push_frame = |handle: &mut MockTransport, seq: u64, kind: FrameKind, ws: u16, ts: u32| {
        let mut flags = rc_proto::HeaderFlags::empty();
        flags.set(rc_proto::HeaderFlags::HAS_WIRE_SEQ);
        let dgs = rc_proto::split_frame_with_wire_seq_and_stream(
            FrameSeq(seq),
            kind,
            flags,
            rc_proto::DESKTOP_STREAM_ID,
            Timestamp(ts),
            Timestamp(ts),
            0,
            Some(ws),
            &[0xAB; 64],
            MAX_PAYLOAD,
        );
        for d in dgs {
            handle.deliver(NetEvent::Datagram(d));
        }
    };

    // 1) 首帧 IDR(1) 到达后，模拟 550ms 闪烁光标持续 10 秒（18 帧，每帧间隔 >500ms 且 <2s）。
    let mut t = 10_000u32;
    *now.lock().unwrap() = t;
    push_frame(&mut handle, 1, FrameKind::Idr, 0, t);
    client
        .tick(Duration::ZERO, std::time::Instant::now())
        .expect("tick idr");
    for i in 1..=18u64 {
        *now.lock().unwrap() = t + 520_000;
        client
            .tick(Duration::ZERO, std::time::Instant::now())
            .expect("tick 520ms gap");
        t += 550_000;
        *now.lock().unwrap() = t;
        push_frame(&mut handle, 1 + i, FrameKind::P, i as u16, t);
        client
            .tick(Duration::ZERO, std::time::Instant::now())
            .expect("tick cursor blink frame");
    }
    assert_eq!(
        client.watchdog_fires(),
        0,
        "健康 550ms 闪烁光标低帧流不得触发 WatchdogStall"
    );
    assert_eq!(client.idr_requests_sent(), 0);

    // 2) 进入完全静屏：2.0s 内不触发；满 2.0s 准时巡检一次；收到 IdrAck 后再满 2.0s 仍准时巡检（无 4s 拍频）。
    *now.lock().unwrap() = t + 1_900_000;
    client
        .tick(Duration::ZERO, std::time::Instant::now())
        .expect("tick 1.9s static");
    assert_eq!(client.idr_requests_sent(), 0);

    let fire1 = t + 2_010_000;
    *now.lock().unwrap() = fire1;
    client
        .tick(Duration::ZERO, std::time::Instant::now())
        .expect("tick 2.01s static");
    assert_eq!(client.idr_requests_sent(), 1);

    *now.lock().unwrap() = fire1 + 20_000;
    handle.deliver_reliable(&ControlMessage::IdrAck { frame_seq: 19 });
    client
        .tick(Duration::ZERO, std::time::Instant::now())
        .expect("tick ack1");

    *now.lock().unwrap() = fire1 + 2_010_000;
    client
        .tick(Duration::ZERO, std::time::Instant::now())
        .expect("tick 2nd 2s static probe");
    assert_eq!(
        client.idr_requests_sent(),
        2,
        "纯静屏应保持 2s 周期巡检，不因 IdrAck 晚到 1 RTT 出现 4s 拍频跳过"
    );
    client.close(ByeReason::Normal).expect("close");
}

#[test]
fn client_idle_click_does_not_spike_watchdog_immediately_and_recovers_at_500ms_despite_stale_ack() {
    use rc_input::{InputEvent, MouseButton};

    let (clock, now) = mutable_clock();
    let clock64_val = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let c64 = {
        let v = Arc::clone(&clock64_val);
        Arc::new(move || v.load(std::sync::atomic::Ordering::Acquire))
    };
    let set_time = |us: u64| {
        *now.lock().unwrap() = us as u32;
        clock64_val.store(us, std::sync::atomic::Ordering::Release);
    };

    let pending_input = Arc::new(std::sync::Mutex::new(Vec::<InputEvent>::new()));
    struct QueueInputCapture(Arc<std::sync::Mutex<Vec<InputEvent>>>);
    impl rc_input::InputCapture for QueueInputCapture {
        fn next_events(&mut self, _timeout: Duration) -> rc_types::Result<Vec<InputEvent>> {
            Ok(std::mem::take(&mut *self.0.lock().unwrap()))
        }
    }

    let mut mock = MockTransport::new();
    mock.deliver_reliable(&welcome_msg(7, req(), proto::AuthStatus::Ok));
    let mut handle = mock.clone();
    let mut c = ClientSessionConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        req(),
        7,
        Box::new(QueueInputCapture(Arc::clone(&pending_input))),
    );
    c.input_window = Duration::ZERO;
    let mut client =
        ClientSession::with_parts(c, Box::new(mock), fake_decoder(0), fake_renderer(), clock)
            .expect("with_parts")
            .with_clock64(c64);
    client.handshake().expect("handshake");

    let push_frame = |handle: &mut MockTransport, seq: u64, kind: FrameKind, ws: u16, ts: u32| {
        let mut flags = rc_proto::HeaderFlags::empty();
        flags.set(rc_proto::HeaderFlags::HAS_WIRE_SEQ);
        let dgs = rc_proto::split_frame_with_wire_seq_and_stream(
            FrameSeq(seq),
            kind,
            flags,
            rc_proto::DESKTOP_STREAM_ID,
            Timestamp(ts),
            Timestamp(ts),
            0,
            Some(ws),
            &[0xAB; 64],
            MAX_PAYLOAD,
        );
        for d in dgs {
            handle.deliver(NetEvent::Datagram(d));
        }
    };

    let base_inst = std::time::Instant::now();
    set_time(10_000);
    push_frame(&mut handle, 1, FrameKind::Idr, 0, 10_000);
    client.tick(Duration::ZERO, base_inst).expect("tick idr");

    // 1) 静屏 1.2s（已超过 500ms 且距 2s 静态周期尚有 800ms）后用户突然点击：
    //    点击瞬间（1.210s）和 480ms 内（1.690s）绝不得立刻误触看门狗！
    set_time(1_210_000);
    pending_input.lock().unwrap().push(InputEvent::MouseButton {
        button: MouseButton::Left,
        pressed: true,
    });
    client
        .tick(Duration::ZERO, base_inst + Duration::from_millis(1_200))
        .expect("tick click");
    assert_eq!(
        client.idr_requests_sent(),
        0,
        "1.2s 静屏后点击瞬间绝不能立即误触发 WatchdogStall"
    );

    // 2) 点击前在途的旧静屏 IdrAck(1) 迟到：不得写入 confirmed_static_tail 吞掉 500ms 恢复！
    set_time(1_220_000);
    handle.deliver_reliable(&ControlMessage::IdrAck { frame_seq: 1 });
    client
        .tick(Duration::ZERO, base_inst + Duration::from_millis(1_210))
        .expect("tick stale ack");
    assert_eq!(client.idr_requests_sent(), 0);

    set_time(1_690_000);
    client
        .tick(Duration::ZERO, base_inst + Duration::from_millis(1_680))
        .expect("tick 480ms post-click");
    assert_eq!(client.idr_requests_sent(), 0);

    // 3) 点击后满 500ms（1.720s，仍早于 2s 静态周期）无响应新帧：必须准时触发 500ms WatchdogStall 恢复！
    set_time(1_720_000);
    client
        .tick(Duration::ZERO, base_inst + Duration::from_millis(1_710))
        .expect("tick 510ms post-click");
    assert_eq!(
        client.idr_requests_sent(),
        1,
        "用户输入超过 500ms 无画面回应必须准时触发 WatchdogStall，绝不被点击前旧 IdrAck 吞掉"
    );

    // 4) 模拟被控端因静态抑制回发 IdrAck(2)（声称已发出丢在网上的尾帧 2）：
    //    Client 进入 AwaitFrame(2)，超时后必须将 WatchdogStall 升级为 DecoderNeedKeyframe 穿透静态抑制打破活锁！
    set_time(1_730_000);
    handle.deliver_reliable(&ControlMessage::IdrAck { frame_seq: 2 });
    client
        .tick(Duration::ZERO, base_inst + Duration::from_millis(1_720))
        .expect("tick suppressed ack for missing tail");
    assert_eq!(client.idr_requests_sent(), 1);

    set_time(2_100_000);
    client
        .tick(Duration::ZERO, base_inst + Duration::from_millis(2_090))
        .expect("tick await_frame timeout escalation");
    assert_eq!(client.idr_requests_sent(), 2);
    assert_eq!(
        client.idr_requests_sent_by_reason(),
        [1, 1, 0],
        "AwaitFrame 超时必须从 WatchdogStall 升级为 DecoderNeedKeyframe，彻底打破静态抑制活锁"
    );
    client.close(ByeReason::Normal).expect("close");
}
