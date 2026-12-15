use super::*;

/// H6 回归：HostSession 在 `handle_reconnect` 命中后自动重置剪贴板纪元态，
/// 时钟归零到 0 后本地剪贴板变更仍可正常同步且保留统计。
#[test]
fn host_reset_clipboard_epoch_on_reconnect_allows_sync_after_clock_reset() {
    let (inj, _) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken(Box::new(inj), caps());
    let cb = crate::testkit::SharedFakeClipboard::new();
    let cb_ctrl = cb.clone();
    host.enable_clipboard(Box::new(cb));

    // 旧纪元高位时刻基线 + 发送 1 条
    host.pump_clipboard(4_000_000_000).expect("baseline");
    cb_ctrl.simulate_local_copy(Some("before-reconnect"));
    host.pump_clipboard(4_000_010_000).expect("send 1");
    assert_eq!(host.clipboard_stats().sent, 1);

    // 断线 + resume 命中（自动 reset_clipboard_epoch）
    let _ = &mut handle;
    host.on_disconnected(4_000_020_000);
    let mut t2 = MockTransport::new();
    t2.deliver_reliable(&ControlMessage::ReconnectRequest {
        session_id: 4242,
        resume: true,
    });
    host.offer_transport(Box::new(t2)).expect("offer t2");
    assert_eq!(
        host.tick_detached(4_000_050_000).expect("resume"),
        DetachOutcome::Resumed
    );

    // 新纪元时钟归零到 0 → 首拍基线，随后变更立发（不被旧 last_sent_us 卡死）
    host.pump_clipboard(0).expect("new baseline");
    cb_ctrl.simulate_local_copy(Some("after-reset"));
    host.pump_clipboard(1_000).expect("send 2");
    assert_eq!(host.clipboard_stats().sent, 2);
    host.close(ByeReason::Normal).expect("close");
}

/// Issue #42 回归：`HostSession::set_clipboard_min_poll_interval_us` 正确透传至
/// `ClipboardChannel`，60fps 1 秒（60 拍）内对 `change_count()` 的调用严格 `<= 21`。
#[test]
fn host_clipboard_min_poll_interval_throttles_change_count() {
    use std::sync::atomic::{AtomicU64, Ordering};

    struct CountingSharedClipboard {
        inner: crate::testkit::SharedFakeClipboard,
        calls: Arc<AtomicU64>,
    }

    impl crate::ClipboardBackend for CountingSharedClipboard {
        fn change_count(&mut self) -> rc_types::Result<u64> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            self.inner.change_count()
        }
        fn read_text(&mut self) -> rc_types::Result<Option<String>> {
            self.inner.read_text()
        }
        fn write_text(&mut self, text: &str) -> rc_types::Result<()> {
            self.inner.write_text(text)
        }
    }

    let (inj, _) = RecordingInjector::new();
    let (mut host, _handle) = handshaken(Box::new(inj), caps());
    let shared = crate::testkit::SharedFakeClipboard::new();
    let calls = Arc::new(AtomicU64::new(0));
    host.enable_clipboard(Box::new(CountingSharedClipboard {
        inner: shared.clone(),
        calls: Arc::clone(&calls),
    }));
    host.set_clipboard_min_poll_interval_us(50_000);

    for frame in 0u64..60 {
        if frame == 10 {
            shared.simulate_local_copy(Some("host-copy"));
        }
        host.pump_clipboard(frame * 16_667).expect("pump");
    }
    assert!(
        calls.load(Ordering::Acquire) <= 21,
        "HostSession 50ms 节流下 60 拍调用 change_count() 应 <= 21，实测 {}",
        calls.load(Ordering::Acquire)
    );
    assert_eq!(host.clipboard_stats().sent, 1);
    host.close(ByeReason::Normal).expect("close");
}

#[test]
fn host_reconfigure_stream_rebuilds_pipeline_and_continues_streaming() {
    use rc_capture::{DisplayInfo, FakeBackend, FakeBackendConfig, FakeContent};
    use rc_encode::{EncoderConfig, FakeEncoder};
    use rc_types::{DisplayId, Resolution};

    let (inj, _) = RecordingInjector::new();
    let initial_caps = SessionParams {
        width: 1920,
        height: 1080,
        fps: 144,
        bitrate_bps: 20_000_000,
    };
    let mut cfg = host_cfg(Box::new(inj));
    cfg.caps = initial_caps;
    cfg.pipeline.resolution = Resolution::new(1920, 1080);
    cfg.pipeline.fps = 60;
    cfg.pipeline.bitrate_bps = 12_000_000;

    let mut transport = MockTransport::new();
    let handle = transport.clone();
    transport.deliver_reliable(&hello_msg(
        SessionParams {
            width: 1920,
            height: 1080,
            fps: 60,
            bitrate_bps: 12_000_000,
        },
        proto::AuthMethod::None,
    ));

    let mut host = HostSession::with_parts(
        cfg,
        Box::new(transport),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");

    let built_configs = Arc::new(std::sync::Mutex::new(Vec::<(u32, u32, u32, u32)>::new()));
    let built_configs_cb = Arc::clone(&built_configs);
    host.set_pipeline_factory_for(Box::new(move |pcfg| {
        built_configs_cb.lock().unwrap().push((
            pcfg.resolution.width,
            pcfg.resolution.height,
            pcfg.fps,
            pcfg.bitrate_bps,
        ));
        let cap = FakeBackend::new(FakeBackendConfig {
            display: DisplayInfo {
                id: DisplayId(0),
                resolution: pcfg.resolution,
                scale: 1.0,
                hdr: false,
            },
            fps: pcfg.fps,
            content: FakeContent::Dynamic,
            dirty_rect: None,
        })?;
        let enc = FakeEncoder::with_tuning(
            EncoderConfig {
                resolution: pcfg.resolution,
                fps: pcfg.fps,
                bitrate_bps: pcfg.bitrate_bps,
                ..EncoderConfig::default()
            },
            500,
            128,
        )?;
        HostPipeline::with_backends_paced(pcfg.clone(), Box::new(cap), Box::new(enc), true)
    }));

    let granted = host.handshake().expect("handshake");
    assert_eq!(granted.width, 1920);
    assert_eq!(granted.height, 1080);
    assert_eq!(granted.fps, 60);
    assert_eq!(host.pipeline_generation(), 1);

    // 先驱动出至少 1 帧数据报
    for _ in 0..200 {
        let r = host.tick(Duration::ZERO).expect("tick before reconfig");
        if r.datagrams_sent > 0 {
            break;
        }
        host.pipeline().wait_event(Duration::from_millis(5));
    }
    let before_dgs = handle.datagrams_sent();
    assert!(!before_dgs.is_empty(), "切换前应已产出媒体数据报");
    let max_seq_before = before_dgs
        .iter()
        .filter_map(|d| {
            rc_proto::MediaHeader::parse_datagram(d)
                .ok()
                .map(|(h, _)| h.frame_seq.0)
        })
        .max()
        .expect("header seq");

    // 幂等空操作：与当前参数一致不重建管线
    let noop = host
        .reconfigure_stream(1920, 1080, Some(60), None)
        .expect("noop reconfigure");
    assert_eq!(noop, granted);
    assert_eq!(host.pipeline_generation(), 1);

    // 热切换到 1280x720@120fps（允许 max_resolution 覆盖，奇数自动向下取偶）
    let updated = host
        .reconfigure_stream(1281, 721, Some(120), Some(Resolution::new(3024, 1964)))
        .expect("live reconfigure");
    assert_eq!(updated.width, 1280);
    assert_eq!(updated.height, 720);
    assert_eq!(updated.fps, 120);
    assert_eq!(host.negotiated(), Some(updated));
    assert_eq!(host.pipeline_generation(), 2);

    // 切换后继续驱动，应持续产出新数据报且线上 frame_seq 严格大于切换前
    let count_after_reconfig = handle.datagrams_sent().len();
    let mut got_new_frame = false;
    for _ in 0..200 {
        let _ = host.tick(Duration::ZERO).expect("tick after reconfig");
        let cur_dgs = handle.datagrams_sent();
        if cur_dgs.len() > count_after_reconfig {
            let max_seq_after = cur_dgs[count_after_reconfig..]
                .iter()
                .filter_map(|d| {
                    rc_proto::MediaHeader::parse_datagram(d)
                        .ok()
                        .map(|(h, _)| h.frame_seq.0)
                })
                .max()
                .expect("new header seq");
            assert!(
                max_seq_after > max_seq_before,
                "热切换后线上 frame_seq({max_seq_after}) 必须严格大于切换前({max_seq_before})"
            );
            got_new_frame = true;
            break;
        }
        host.pipeline().wait_event(Duration::from_millis(5));
    }
    assert!(got_new_frame, "reconfigure_stream 后管线必须继续持续出帧");

    // 验证工厂确实收到 (1920,1080,60) 和 (1280,720,120) 两次构造
    let recorded = built_configs.lock().unwrap().clone();
    assert_eq!(
        recorded,
        vec![(1920, 1080, 60, 12_000_000), (1280, 720, 120, 12_000_000)]
    );

    host.close(ByeReason::Normal).expect("close");
}

#[test]
fn has_pending_pipeline_work_and_set_injector_screen_size_work() {
    struct SizeTrackInjector {
        sizes: Arc<Mutex<Vec<(u32, u32)>>>,
    }
    impl InputInjector for SizeTrackInjector {
        fn inject(&mut self, _events: &[InputEvent]) -> Result<()> {
            Ok(())
        }
        fn set_screen_size(&mut self, w: u32, h: u32) {
            self.sizes.lock().unwrap().push((w, h));
        }
    }

    let sizes = Arc::new(Mutex::new(Vec::new()));
    let transport = MockTransport::new();
    let cfg = HostSessionConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        SessionParams {
            width: 64,
            height: 64,
            fps: 30,
            bitrate_bps: 1_000_000,
        },
        Box::new(SizeTrackInjector {
            sizes: Arc::clone(&sizes),
        }),
    );
    let cap = FakeBackend::new(FakeBackendConfig {
        fps: 30,
        content: FakeContent::Static,
        ..FakeBackendConfig::default()
    })
    .unwrap();
    let enc = FakeEncoder::new(EncoderConfig {
        resolution: rc_types::Resolution::new(1920, 1080),
        fps: 30,
        ..EncoderConfig::default()
    })
    .unwrap();
    let mut session = HostSession::with_parts(
        cfg,
        Box::new(transport),
        Box::new(cap),
        Box::new(enc),
        Arc::new(|| 0),
    )
    .unwrap();

    assert!(!session.has_pending_pipeline_work());
    session.set_injector_screen_size(1800, 1169);
    assert_eq!(*sizes.lock().unwrap(), vec![(1800, 1169)]);
}

#[test]
fn zero_requested_resolution_negotiates_host_current_caps() {
    for (w, h) in [(3440, 1440), (3840, 2160), (1512, 982)] {
        let caps = SessionParams {
            width: w,
            height: h,
            fps: 120,
            bitrate_bps: 40_000_000,
        };
        let req = SessionParams {
            width: 0,
            height: 0,
            fps: 120,
            bitrate_bps: 40_000_000,
        };
        let granted = clamp_params_with_aspect(&req, &caps, true);
        assert_eq!(granted.width, w & !1);
        assert_eq!(granted.height, h & !1);
    }

    // Single-zero degenerate dimension must still remain 0 and be rejected by handshake.
    let caps = SessionParams {
        width: 3440,
        height: 1440,
        fps: 120,
        bitrate_bps: 40_000_000,
    };
    let bad = clamp_params_with_aspect(
        &SessionParams {
            width: 0,
            height: 1080,
            fps: 120,
            bitrate_bps: 40_000_000,
        },
        &caps,
        true,
    );
    assert_eq!(bad.width, 0);
}

#[test]
fn handle_reconnect_rejects_fast_resume_when_allow_owner_control_disabled() {
    let mut t = MockTransport::new();
    t.deliver_reliable(&ControlMessage::Hello(Hello {
        version: PROTOCOL_VERSION,
        session_id: 777,
        requested: caps(),
        auth_method: crate::proto::AuthMethod::None,
        auth_payload: Vec::new(),
    }));
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(RecordingInjector::new().0)),
        Box::new(t),
        fake_capture(FakeContent::Static),
        fake_encoder(),
        zero_clock(),
    )
    .expect("host with_parts");
    host.handshake().expect("initial handshake");
    host.on_disconnected(1_000);
    assert_eq!(host.state(), SessionState::Detached);

    // Simulate allow_owner_control flipped to false while Detached -> fast resume must miss
    host.cfg.auth.allow_owner_control = false;
    let cand = MockTransport::new();
    host.offer_transport(Box::new(cand)).expect("offer cand");
    let w = host
        .handle_reconnect(
            &ReconnectRequest {
                session_id: 777,
                resume: true,
            },
            2_000,
        )
        .expect("handle_reconnect");
    assert!(
        !w.host_flags.resume_accepted(),
        "allow_owner_control=false 必须拒绝快速 resume"
    );
}

#[test]
fn host_pause_and_resume_media_keeps_control_alive_and_forces_idr() {
    let (inj, _) = RecordingInjector::new();
    let (mut host, mut handle) = handshaken(Box::new(inj), caps());
    host.set_pipeline_factory(scripted_pipeline_factory());

    assert!(!host.is_media_paused());
    assert!(host.has_pipeline());
    drive_until_datagram(&mut host, &handle, 400);
    let dgs_before_pause = handle.datagrams_sent();
    assert!(!dgs_before_pause.is_empty());
    let max_seq_before = dgs_before_pause
        .iter()
        .filter_map(|d| {
            rc_proto::MediaHeader::parse_datagram(d)
                .ok()
                .map(|(h, _)| h.frame_seq.0)
        })
        .max()
        .expect("frame seq before pause");

    // 暂停媒体（幂等）：销毁管线、保持 Streaming 与 transport 存活
    host.pause_media();
    host.pause_media();
    assert!(host.is_media_paused());
    assert!(!host.has_pipeline());
    assert_eq!(host.state(), SessionState::Streaming);

    let dgs_at_pause = handle.datagrams_sent().len();
    // 暂停期间：零视频帧产出，但 ProbePing 与 ToolChannel 照常处理
    handle.deliver_reliable(&ControlMessage::ProbePing {
        probe_id: 11,
        sender_clock_us: 123_456,
    });
    handle.deliver_reliable(
        &ControlMessage::tool_channel(crate::proto::TOOL_CHANNEL_TERMINAL, b"ls\n".to_vec())
            .unwrap(),
    );
    let r = host.tick(Duration::ZERO).expect("tick while media paused");
    assert_eq!(r.datagrams_sent, 0);
    assert_eq!(r.control_msgs_handled, 2);
    assert_eq!(handle.datagrams_sent().len(), dgs_at_pause);
    assert_eq!(
        host.drain_tool_messages(),
        vec![(crate::proto::TOOL_CHANNEL_TERMINAL, b"ls\n".to_vec())]
    );
    assert!(
        handle.reliable_decoded().iter().any(|m| matches!(
            m,
            ControlMessage::ProbePong {
                probe_id: 11,
                echoed_clock_us: 123_456,
                ..
            }
        )),
        "暂停期间 ProbePing 必须照常回复 ProbePong"
    );

    // 恢复媒体：热重建管线、生成代次 +1、立即产出新 IDR 且线上 frame_seq 严格递增
    let gen_before = host.pipeline_generation();
    host.resume_media().expect("resume_media");
    assert!(!host.is_media_paused());
    assert!(host.has_pipeline());
    assert_eq!(host.pipeline_generation(), gen_before + 1);

    let mut got_idr_after_resume = false;
    for _ in 0..400 {
        let _ = host.tick(Duration::ZERO).expect("tick after resume");
        let all_dgs = handle.datagrams_sent();
        if all_dgs.len() > dgs_at_pause {
            let new_dgs = &all_dgs[dgs_at_pause..];
            for d in new_dgs {
                if let Ok((h, _)) = rc_proto::MediaHeader::parse_datagram(d) {
                    assert!(
                        h.frame_seq.0 > max_seq_before,
                        "恢复后 frame_seq({}) 必须严格大于暂停前({})",
                        h.frame_seq.0,
                        max_seq_before
                    );
                }
            }
            if !crate::watchdog::idr_frame_seqs(new_dgs).is_empty() {
                got_idr_after_resume = true;
                break;
            }
        }
        host.pipeline().wait_event(Duration::from_millis(5));
    }
    assert!(got_idr_after_resume, "resume_media 后必须产出首帧 IDR");
    host.close(ByeReason::Normal).expect("close");
}

#[test]
fn host_client_idle_watchdog_disconnects_at_8s_and_static_screen_ping_survives() {
    let (now, clock) = mutable_clock();
    let (inj, _) = RecordingInjector::new();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let mut handle = mock.clone();
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(mock),
        fake_capture(FakeContent::Static),
        fake_encoder(),
        clock,
    )
    .expect("with_parts");
    host.set_client_idle_timeout_us(HOST_CLIENT_IDLE_TIMEOUT_US);
    host.set_reconnect(ReconnectConfig {
        resume_ttl: Duration::ZERO,
        ..ReconnectConfig::default()
    })
    .expect("set_reconnect");
    host.handshake().expect("handshake");
    assert_eq!(host.state(), SessionState::Streaming);
    assert_eq!(host.idle_since_last_client_rx_us(0), 0);

    // 静屏 + 每 1s ProbePing 持续 15s：绝不误杀
    for sec in 1..=15u64 {
        let t = sec * 1_000_000;
        *now.lock().unwrap() = t;
        handle.deliver_reliable(&ControlMessage::ProbePing {
            probe_id: sec as u32,
            sender_clock_us: t,
        });
        host.tick(Duration::ZERO).expect("tick with 1s ping");
        assert_eq!(host.state(), SessionState::Streaming);
        assert_eq!(host.idle_since_last_client_rx_us(t), 0);
    }

    // 停止心跳：7.999999s 仍保持 Streaming
    let base = 15_000_000u64;
    *now.lock().unwrap() = base + HOST_CLIENT_IDLE_TIMEOUT_US - 1;
    host.tick(Duration::ZERO).expect("tick just before 8s");
    assert_eq!(host.state(), SessionState::Streaming);
    assert_eq!(
        host.idle_since_last_client_rx_us(base + HOST_CLIENT_IDLE_TIMEOUT_US - 1),
        HOST_CLIENT_IDLE_TIMEOUT_US - 1
    );

    // 恰好满 8s：触发 on_disconnected → Detached；resume_ttl=0 时 tick_detached 立即拆管线
    *now.lock().unwrap() = base + HOST_CLIENT_IDLE_TIMEOUT_US;
    host.tick(Duration::ZERO).expect("tick at 8s");
    assert_eq!(host.state(), SessionState::Detached);
    assert_eq!(host.reconnect_stats().disconnects, 1);
    assert_eq!(
        host.tick_detached(base + HOST_CLIENT_IDLE_TIMEOUT_US)
            .expect("tick_detached"),
        DetachOutcome::TornDown
    );
    host.close(ByeReason::Normal).expect("close");
}

#[test]
fn host_epoch_reset_flag_and_activity_clock_reanchor_keep_watchdog_alive() {
    let (now, clock) = mutable_clock();
    let (inj, _) = RecordingInjector::new();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(mock),
        fake_capture(FakeContent::Static),
        fake_encoder(),
        clock,
    )
    .expect("with_parts");
    host.set_client_idle_timeout_us(HOST_CLIENT_IDLE_TIMEOUT_US);
    host.handshake().expect("handshake");
    assert!(!host.is_pending_epoch_reset());

    // 1) 70 分钟 Bye(Refresh) 进 Detached 时 is_pending_epoch_reset() 必须为 true。
    let refresh_at = host.reconnect_config().refresh_guard_us;
    *now.lock().unwrap() = refresh_at;
    assert!(host.check_refresh(refresh_at).expect("check_refresh"));
    assert_eq!(host.state(), SessionState::Detached);
    assert!(host.is_pending_epoch_reset());

    // 2) 新会话在旧纪元高时间戳下完成握手，驱动器随后归零时钟并调用 reset_activity_clock(0)：
    //    8s 客户端失活看门狗必须在 8s 准确触发，不得因旧高时间戳失明。
    let mut mock2 = MockTransport::new();
    mock2.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    host.offer_transport(Box::new(mock2))
        .expect("offer_transport");
    assert_eq!(
        host.tick_detached(refresh_at).expect("replaced"),
        DetachOutcome::Replaced
    );
    assert_eq!(host.state(), SessionState::Streaming);
    // Welcome 发出但未收到新连接首条客户端消息前，pending_epoch_reset 仍保持 true。
    assert!(host.is_pending_epoch_reset());

    *now.lock().unwrap() = 0;
    host.reset_activity_clock(0);
    assert_eq!(host.idle_since_last_client_rx_us(0), 0);

    *now.lock().unwrap() = HOST_CLIENT_IDLE_TIMEOUT_US - 1;
    host.tick(Duration::ZERO).expect("tick before 8s");
    assert_eq!(host.state(), SessionState::Streaming);

    *now.lock().unwrap() = HOST_CLIENT_IDLE_TIMEOUT_US;
    host.tick(Duration::ZERO).expect("tick at 8s");
    assert_eq!(
        host.state(),
        SessionState::Detached,
        "reset_activity_clock 归零后 8s 看门狗必须正常触发"
    );
    host.close(ByeReason::Normal).expect("close");
}

#[test]
fn static_watchdog_stall_suppression_respects_450ms_window_drops_and_non_watchdog_reasons() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    struct GatedCapture {
        inner: Box<dyn CaptureBackend>,
        emit: Arc<AtomicBool>,
        clock: SessionClock,
    }

    impl CaptureBackend for GatedCapture {
        fn next_frame(&mut self, timeout: Duration) -> Result<Option<rc_capture::CapturedFrame>> {
            if !self.emit.load(Ordering::Acquire) {
                return Ok(None);
            }
            let mut frame = self.inner.next_frame(timeout)?;
            if let Some(ref mut f) = frame {
                f.timestamp = rc_types::Timestamp((self.clock)());
            }
            Ok(frame)
        }
        fn poll_invalidation(&mut self) -> Option<rc_capture::InvalidationReason> {
            self.inner.poll_invalidation()
        }
        fn rebuild(&mut self) -> Result<()> {
            self.inner.rebuild()
        }
        fn display_info(&self) -> DisplayInfo {
            self.inner.display_info()
        }
    }

    struct DropCountingMockTransport {
        inner: MockTransport,
        dropped: Arc<AtomicU64>,
    }

    impl Transport for DropCountingMockTransport {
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
            self.inner.stats()
        }
        fn tx_dropped_datagrams(&self) -> u64 {
            self.dropped.load(Ordering::Acquire)
        }
    }

    let (now, clock) = mutable_clock();
    let emit = Arc::new(AtomicBool::new(true));
    let dropped = Arc::new(AtomicU64::new(0));
    let (inj, _) = RecordingInjector::new();

    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let mut handle = mock.clone();

    let capture = GatedCapture {
        inner: fake_capture(FakeContent::Dynamic),
        emit: Arc::clone(&emit),
        clock: Arc::clone(&clock),
    };
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(DropCountingMockTransport {
            inner: mock,
            dropped: Arc::clone(&dropped),
        }),
        Box::new(capture),
        fake_encoder(),
        clock,
    )
    .expect("with_parts");
    host.handshake().expect("handshake");

    // Emit frame 1 (IDR) and frame 2 (P) so pipeline is past initial IDR.
    drive_until_datagram(&mut host, &handle, 400);
    drive_until_datagram(&mut host, &handle, 400);

    let drive_next_frame_is_idr =
        |host: &mut HostSession, handle: &MockTransport, emit: &AtomicBool| -> bool {
            emit.store(true, Ordering::Release);
            let prev = handle.datagrams_sent().len();
            drive_until_datagram(host, handle, 400);
            emit.store(false, Ordering::Release);
            let dg = &handle.datagrams_sent()[prev];
            rc_pipeline::host::datagram_header(dg)
                .expect("header")
                .is_idr()
        };

    // Pause capture to simulate static screen; clock at 0 -> advance >= 450ms (500ms).
    emit.store(false, Ordering::Release);
    *now.lock().unwrap() = 500_000;
    handle.deliver_reliable(&ControlMessage::IdrRequest {
        reason: proto::IdrReason::WatchdogStall,
    });
    host.tick(Duration::ZERO).expect("tick static watchdog");
    assert!(
        !drive_next_frame_is_idr(&mut host, &handle, &emit),
        "static screen >= 450ms with 0 tx drop delta must suppress WatchdogStall IDR"
    );

    // Within < 450ms (e.g. +449_999us = 949_999us): WatchdogStall must still arm IDR (real blackout).
    *now.lock().unwrap() = 949_999;
    handle.deliver_reliable(&ControlMessage::IdrRequest {
        reason: proto::IdrReason::WatchdogStall,
    });
    host.tick(Duration::ZERO).expect("tick active watchdog");
    assert!(
        drive_next_frame_is_idr(&mut host, &handle, &emit),
        "WatchdogStall within < 450ms of last sent frame must arm IDR"
    );

    // >= 450ms static, BUT tx_dropped_datagrams increased -> must arm IDR.
    *now.lock().unwrap() = 949_999 + 500_000;
    dropped.fetch_add(1, Ordering::Release);
    handle.deliver_reliable(&ControlMessage::IdrRequest {
        reason: proto::IdrReason::WatchdogStall,
    });
    host.tick(Duration::ZERO).expect("tick dropped watchdog");
    assert!(
        drive_next_frame_is_idr(&mut host, &handle, &emit),
        "WatchdogStall after tx drop delta > 0 must arm IDR"
    );

    // >= 450ms static with 0 drop delta, BUT DecoderNeedKeyframe -> must arm IDR.
    *now.lock().unwrap() = 949_999 + 1_000_000;
    handle.deliver_reliable(&ControlMessage::IdrRequest {
        reason: proto::IdrReason::DecoderNeedKeyframe,
    });
    host.tick(Duration::ZERO)
        .expect("tick decoder need keyframe");
    assert!(
        drive_next_frame_is_idr(&mut host, &handle, &emit),
        "DecoderNeedKeyframe must always arm IDR regardless of static duration"
    );

    host.close(ByeReason::Normal).expect("close");

    // u32 wrap boundary: start session near u32::MAX (below refresh_guard_us) and wrap past 0 by >= 450ms.
    let (now2, clock2) = mutable_clock();
    *now2.lock().unwrap() = u64::from(u32::MAX) - 100_000;
    let emit2 = Arc::new(AtomicBool::new(true));
    let (inj2, _) = RecordingInjector::new();
    let mut mock2 = MockTransport::new();
    mock2.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let mut handle2 = mock2.clone();
    let capture2 = GatedCapture {
        inner: fake_capture(FakeContent::Dynamic),
        emit: Arc::clone(&emit2),
        clock: Arc::clone(&clock2),
    };
    let mut host2 = HostSession::with_parts(
        host_cfg(Box::new(inj2)),
        Box::new(mock2),
        Box::new(capture2),
        fake_encoder(),
        clock2,
    )
    .expect("with_parts wrap");
    host2.handshake().expect("handshake wrap");
    drive_until_datagram(&mut host2, &handle2, 400);
    drive_until_datagram(&mut host2, &handle2, 400);
    emit2.store(false, Ordering::Release);
    // Advance across u32::MAX wrap by 450_000us -> wrapped u32 = 349_999.
    *now2.lock().unwrap() = 349_999;
    handle2.deliver_reliable(&ControlMessage::IdrRequest {
        reason: proto::IdrReason::WatchdogStall,
    });
    host2.tick(Duration::ZERO).expect("tick wrap watchdog");
    assert!(
        !drive_next_frame_is_idr(&mut host2, &handle2, &emit2),
        "u32 wrapping_sub >= 450ms must also suppress static WatchdogStall"
    );

    host2.close(ByeReason::Normal).expect("close wrap");
}

#[test]
fn host_tick_runs_pipeline_before_blocking_on_idle_transport_poll_budget() {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct RecordingSleepTransport {
        inner: MockTransport,
        poll_budgets: Arc<Mutex<Vec<Duration>>>,
    }

    impl Transport for RecordingSleepTransport {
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
            self.poll_budgets.lock().unwrap().push(timeout);
            let out = self.inner.poll(Duration::ZERO)?;
            if out.is_empty() && !timeout.is_zero() {
                std::thread::sleep(timeout);
            }
            Ok(out)
        }
        fn stats(&self) -> rc_net::NetStats {
            self.inner.stats()
        }
    }

    struct ToggleCapture {
        inner: Box<dyn CaptureBackend>,
        emit: Arc<AtomicBool>,
    }

    impl CaptureBackend for ToggleCapture {
        fn next_frame(&mut self, timeout: Duration) -> Result<Option<rc_capture::CapturedFrame>> {
            if !self.emit.load(Ordering::Acquire) {
                return Ok(None);
            }
            self.inner.next_frame(timeout)
        }
        fn poll_invalidation(&mut self) -> Option<rc_capture::InvalidationReason> {
            self.inner.poll_invalidation()
        }
        fn rebuild(&mut self) -> Result<()> {
            self.inner.rebuild()
        }
        fn display_info(&self) -> DisplayInfo {
            self.inner.display_info()
        }
    }

    let poll_budgets = Arc::new(Mutex::new(Vec::new()));
    let emit = Arc::new(AtomicBool::new(false));
    let (inj, _) = RecordingInjector::new();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let handle = mock.clone();
    let mut cfg = host_cfg(Box::new(inj));
    cfg.pace_capture = false;
    let mut host = HostSession::with_parts(
        cfg,
        Box::new(RecordingSleepTransport {
            inner: mock,
            poll_budgets: Arc::clone(&poll_budgets),
        }),
        Box::new(ToggleCapture {
            inner: fake_capture(FakeContent::Dynamic),
            emit: Arc::clone(&emit),
        }),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");
    host.handshake().expect("handshake");
    poll_budgets.lock().unwrap().clear();

    // 1) Even when pipeline is idle and caller passes 50ms budget, first poll is Duration::ZERO
    //    and tail poll is capped at 500us (finishes well under 20ms).
    let t0 = Instant::now();
    let r_idle = host.tick(Duration::from_millis(50)).expect("idle tick");
    let idle_elapsed = t0.elapsed();
    assert!(!r_idle.busy);
    assert!(
        idle_elapsed < Duration::from_millis(20),
        "idle tick took {idle_elapsed:?}, must cap tail poll at 500us"
    );
    assert_eq!(
        *poll_budgets.lock().unwrap(),
        vec![Duration::ZERO, Duration::from_micros(500)]
    );

    // 2) When capture produces a frame, drive ticks with 50ms budget until datagrams are sent:
    //    no poll ever sees >500us, and the tick that emits datagrams polls Duration::ZERO only.
    emit.store(true, Ordering::Release);
    let t1 = Instant::now();
    let mut sent_in_tick = false;
    for _ in 0..400 {
        poll_budgets.lock().unwrap().clear();
        let r_busy = host.tick(Duration::from_millis(50)).expect("busy tick");
        let budgets = poll_budgets.lock().unwrap().clone();
        assert!(
            budgets.iter().all(|&d| d <= Duration::from_micros(500)),
            "host.tick must never block >500us on idle transport poll: {budgets:?}"
        );
        if r_busy.datagrams_sent > 0 {
            assert!(r_busy.busy);
            assert_eq!(budgets, vec![Duration::ZERO]);
            sent_in_tick = true;
            break;
        }
        host.pipeline().wait_event(Duration::from_millis(2));
    }
    emit.store(false, Ordering::Release);
    let busy_elapsed = t1.elapsed();
    assert!(sent_in_tick, "expected frame datagrams within 400 rounds");
    assert!(
        busy_elapsed < Duration::from_millis(100),
        "busy loop took {busy_elapsed:?}"
    );
    assert!(!handle.datagrams_sent().is_empty());

    host.close(ByeReason::Normal).expect("close");
}

/// M6 回归：`pipeline_factory_for` 在握手、热切、强制重建与恢复媒体时若选择回退帧率，
/// `HostSession` 必须回读 `pipeline.effective_fps()` 同步到 `Welcome`、`negotiated().fps` 与返回值。
#[test]
fn host_reads_back_pipeline_effective_fps_on_build_reconfig_and_resume() {
    use rc_capture::{FakeBackend, FakeBackendConfig};
    use rc_encode::{EncoderConfig, FakeEncoder};
    use rc_pipeline::HostPipeline;
    use rc_types::{DisplayId, Resolution};
    use std::sync::Mutex;

    let (inj, _events) = RecordingInjector::new();
    let cfg = HostSessionConfig {
        caps: SessionParams {
            width: 1920,
            height: 1080,
            fps: 120,
            bitrate_bps: 20_000_000,
        },
        ..host_cfg(Box::new(inj))
    };
    let mut transport = MockTransport::new();
    transport.deliver_reliable(&hello_msg(
        SessionParams {
            width: 1920,
            height: 1080,
            fps: 120,
            bitrate_bps: 20_000_000,
        },
        proto::AuthMethod::None,
    ));
    let handle = transport.clone();

    let mut host = HostSession::with_parts(
        cfg,
        Box::new(transport),
        fake_capture(FakeContent::Dynamic),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");

    let fallback_fps_queue = Arc::new(Mutex::new(std::collections::VecDeque::from(vec![
        60u32, // finalize_session
        30u32, // reconfigure_stream
        45u32, // force_reconfigure_stream
        24u32, // resume_media
    ])));
    let queue_cb = Arc::clone(&fallback_fps_queue);
    host.set_pipeline_factory_for(Box::new(move |pcfg| {
        let mut actual_cfg = pcfg.clone();
        if let Some(fb) = queue_cb.lock().unwrap().pop_front() {
            actual_cfg.fps = fb;
        }
        let cap = FakeBackend::new(FakeBackendConfig {
            display: DisplayInfo {
                id: DisplayId(0),
                resolution: actual_cfg.resolution,
                scale: 1.0,
                hdr: false,
            },
            fps: actual_cfg.fps,
            content: FakeContent::Dynamic,
            dirty_rect: None,
        })?;
        let enc = FakeEncoder::new(EncoderConfig {
            resolution: actual_cfg.resolution,
            fps: actual_cfg.fps,
            bitrate_bps: actual_cfg.bitrate_bps,
            ..EncoderConfig::default()
        })?;
        HostPipeline::with_backends_paced(actual_cfg, Box::new(cap), Box::new(enc), true)
    }));

    // 1) finalize_session 回读 60fps 并写入 Welcome
    let granted = host.handshake().expect("handshake");
    assert_eq!(granted.fps, 60);
    assert_eq!(host.negotiated().map(|n| n.fps), Some(60));
    let welcome_fps = handle.reliable_decoded().into_iter().find_map(|m| match m {
        ControlMessage::Welcome(w) => Some(w.granted.fps),
        _ => None,
    });
    assert_eq!(welcome_fps, Some(60));

    // 2) reconfigure_stream 回读 30fps
    let reconfig = host
        .reconfigure_stream(1280, 720, Some(120), Some(Resolution::new(1920, 1080)))
        .expect("reconfigure_stream");
    assert_eq!(reconfig.fps, 30);
    assert_eq!(host.negotiated().map(|n| n.fps), Some(30));

    // 3) force_reconfigure_stream 回读 45fps
    let forced = host
        .force_reconfigure_stream(1280, 720, Some(30), None, None)
        .expect("force_reconfigure_stream");
    assert_eq!(forced.fps, 45);
    assert_eq!(host.negotiated().map(|n| n.fps), Some(45));

    // 4) pause_media + resume_media 回读 24fps
    host.pause_media();
    host.resume_media().expect("resume_media");
    assert_eq!(host.negotiated().map(|n| n.fps), Some(24));

    host.close(ByeReason::Normal).expect("close");
}

#[test]
fn host_request_idr_on_path_switch_respects_paused_and_inflight_idr() {
    use std::sync::atomic::AtomicUsize;

    struct QueuedIdrTransport {
        inner: MockTransport,
        queued_idr_bytes: Arc<AtomicUsize>,
    }

    impl Transport for QueuedIdrTransport {
        fn send_datagram(&mut self, data: &[u8]) -> rc_types::Result<()> {
            self.inner.send_datagram(data)
        }
        fn send_reliable(&mut self, data: &[u8]) -> rc_types::Result<()> {
            self.inner.send_reliable(data)
        }
        fn send_reliable_urgent(&mut self, data: &[u8]) -> rc_types::Result<()> {
            self.inner.send_reliable_urgent(data)
        }
        fn poll(&mut self, timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
            self.inner.poll(timeout)
        }
        fn stats(&self) -> rc_net::NetStats {
            self.inner.stats()
        }
        fn tx_queued_idr_bytes(&self) -> usize {
            self.queued_idr_bytes.load(Ordering::Acquire)
        }
    }

    let (inj, _) = RecordingInjector::new();
    let queued_idr_bytes = Arc::new(AtomicUsize::new(0));
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));

    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(QueuedIdrTransport {
            inner: mock,
            queued_idr_bytes: Arc::clone(&queued_idr_bytes),
        }),
        fake_capture(FakeContent::Static),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");
    host.handshake().expect("handshake");

    // 1) 空闲无在途 IDR：立即向编码管线转发 IDR 请求
    assert_eq!(host.idr_requests_forwarded_total, 0);
    host.request_idr_on_path_switch();
    assert_eq!(host.idr_requests_forwarded_total, 1);
    assert!(!host.deferred_idr_request);

    // 2) 底层发送队列仍有在途 IDR（queued_idr_bytes > 0）：不立刻叠加新 IDR，而是置位 deferred_idr_request
    queued_idr_bytes.store(4_096, Ordering::Release);
    host.request_idr_on_path_switch();
    assert_eq!(host.idr_requests_forwarded_total, 1);
    assert!(host.deferred_idr_request);

    // 3) 媒体暂停（纯工具态）期间切径：直接跳过，不得触发或置位 IDR
    host.deferred_idr_request = false;
    queued_idr_bytes.store(0, Ordering::Release);
    host.pause_media();
    host.request_idr_on_path_switch();
    assert_eq!(host.idr_requests_forwarded_total, 1);
    assert!(!host.deferred_idr_request);

    host.close(ByeReason::Normal).expect("close");
}

#[test]
fn deferred_initial_pipeline_builds_once_handles_bitrate_clock_reanchor_and_pause() {
    use rc_capture::{FakeBackend, FakeBackendConfig};
    use rc_encode::{Codec, EncoderConfig, FakeEncoder};
    use rc_pipeline::HostPipeline;
    use rc_types::{DisplayId, Resolution};
    use std::sync::atomic::AtomicU32;
    use std::sync::Mutex;

    // 场景 A：开启延迟首次建流 → 握手发 Welcome 但不建管线 → 等待期 SetBitrate 合法记账 →
    // 收到最终参数一次性按目标分辨率与 HEVC 建流，且时钟从 Pending(50_000us) 切回 HostClock(100us)
    // 不得误触发 71.58 分钟刷新断线。
    let (inj, _) = RecordingInjector::new();
    let cfg = HostSessionConfig {
        caps: SessionParams {
            width: 3024,
            height: 1964,
            fps: 60,
            bitrate_bps: 30_000_000,
        },
        ..host_cfg(Box::new(inj))
    };
    let mut transport = MockTransport::new();
    transport.deliver_reliable(&hello_msg(
        SessionParams {
            width: 1512,
            height: 982,
            fps: 60,
            bitrate_bps: 14_000_000,
        },
        proto::AuthMethod::None,
    ));
    let handle = transport.clone();

    let clock_us = Arc::new(AtomicU32::new(50_000));
    let clock_reader = Arc::clone(&clock_us);
    let clock: SessionClock = Arc::new(move || clock_reader.load(Ordering::Acquire));

    let mut host = HostSession::with_parts(
        cfg,
        Box::new(transport),
        fake_capture(FakeContent::Static),
        fake_encoder(),
        clock,
    )
    .expect("with_parts");
    host.set_defer_initial_pipeline_start(true);

    let built_configs = Arc::new(Mutex::new(Vec::<(u32, u32, Codec, u32)>::new()));
    let built_cb = Arc::clone(&built_configs);
    let clock_for_factory = Arc::clone(&clock_us);
    host.set_pipeline_factory_for(Box::new(move |pcfg| {
        built_cb.lock().unwrap().push((
            pcfg.resolution.width,
            pcfg.resolution.height,
            pcfg.codec,
            pcfg.bitrate_bps,
        ));
        // 模拟真后端把 ClockOrigin 从 Pending(50_000) 切换为 HostClock 零点(100)
        clock_for_factory.store(100, Ordering::Release);
        let cap = FakeBackend::new(FakeBackendConfig {
            display: DisplayInfo {
                id: DisplayId(0),
                resolution: pcfg.resolution,
                scale: 1.0,
                hdr: false,
            },
            fps: pcfg.fps,
            content: FakeContent::Static,
            dirty_rect: None,
        })?;
        let enc = FakeEncoder::new(EncoderConfig {
            codec: pcfg.codec,
            resolution: pcfg.resolution,
            fps: pcfg.fps,
            bitrate_bps: pcfg.bitrate_bps,
            ..EncoderConfig::default()
        })?;
        HostPipeline::with_backends_paced(pcfg.clone(), Box::new(cap), Box::new(enc), true)
    }));

    let granted = host.handshake().expect("handshake");
    assert_eq!((granted.width, granted.height), (1512, 982));
    assert!(host.is_initial_pipeline_pending());
    assert!(!host.has_pipeline());
    assert!(!host.is_media_paused());
    assert_eq!(host.pipeline_generation, 0);
    assert!(
        built_configs.lock().unwrap().is_empty(),
        "延迟首次建流开启时，finalize_session 不得预先构建默认 H.264 管线"
    );
    assert!(
        handle
            .reliable_decoded()
            .iter()
            .any(|m| matches!(m, ControlMessage::Welcome(_))),
        "Welcome 必须立即下发"
    );

    // 等待期收到 SetBitrate(Manual) 与 tick() 均不得报错
    host.on_set_bitrate(10_000_000, proto::BitrateReason::Manual as u8)
        .expect("SetBitrate during pending initial pipeline must succeed");
    assert_eq!(host.current_bitrate_bps(), 10_000_000);
    let _ = host.tick(Duration::ZERO).expect("tick while pending");

    // 收到 ClientMediaCaps 触发一次性按 2048x1328 HEVC 首建
    let built = host
        .reconfigure_stream_with_codec(
            2048,
            1328,
            Some(60),
            Some(Resolution::new(3024, 1964)),
            Some(Codec::Hevc),
        )
        .expect("initial deferred build");
    assert_eq!((built.width, built.height), (2048, 1328));
    assert!(!host.is_initial_pipeline_pending());
    assert!(host.has_pipeline());
    assert_eq!(host.pipeline_generation, 1);
    assert_eq!(host.active_codec(), Codec::Hevc);
    assert_eq!(
        *built_configs.lock().unwrap(),
        vec![(2048, 1328, Codec::Hevc, 10_000_000)],
        "整个建连过程必须只构建 1 次目标管线，零抛弃旧管线"
    );
    // 时钟从 50_000 跳回 100 后必须重锚 refresh_base_us，下一拍 tick 绝不触发误刷新断开
    assert_eq!(host.refresh_base_us, Some(100));
    clock_us.store(1_000, Ordering::Release);
    let r = host.tick(Duration::ZERO).expect("tick after reanchor");
    assert!(r.closed.is_none(), "时钟重锚后不得误触发 Bye(Refresh)");
    host.close(ByeReason::Normal).expect("close");

    // 场景 B：目标参数与 Welcome.granted 完全一致（纯 H.264 非 HiDPI）也必须立即首建，不得幂等早退
    let (inj_b, _) = RecordingInjector::new();
    let mut transport_b = MockTransport::new();
    transport_b.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let mut host_b = HostSession::with_parts(
        host_cfg(Box::new(inj_b)),
        Box::new(transport_b),
        fake_capture(FakeContent::Static),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts b");
    host_b.set_defer_initial_pipeline_start(true);
    let builds_b = Arc::new(AtomicU32::new(0));
    let builds_b_cb = Arc::clone(&builds_b);
    host_b.set_pipeline_factory_for(Box::new(move |pcfg| {
        builds_b_cb.fetch_add(1, Ordering::AcqRel);
        let cap = FakeBackend::new(FakeBackendConfig {
            display: DisplayInfo {
                id: DisplayId(0),
                resolution: pcfg.resolution,
                scale: 1.0,
                hdr: false,
            },
            fps: pcfg.fps,
            content: FakeContent::Static,
            dirty_rect: None,
        })?;
        let enc = FakeEncoder::new(EncoderConfig {
            codec: pcfg.codec,
            resolution: pcfg.resolution,
            fps: pcfg.fps,
            bitrate_bps: pcfg.bitrate_bps,
            ..EncoderConfig::default()
        })?;
        HostPipeline::with_backends_paced(pcfg.clone(), Box::new(cap), Box::new(enc), true)
    }));
    let granted_b = host_b.handshake().expect("handshake b");
    assert!(host_b.is_initial_pipeline_pending());
    host_b
        .reconfigure_stream_with_codec(
            granted_b.width,
            granted_b.height,
            Some(granted_b.fps),
            None,
            Some(Codec::H264),
        )
        .expect("same-params initial build must not early-return");
    assert!(!host_b.is_initial_pipeline_pending());
    assert!(host_b.has_pipeline());
    assert_eq!(builds_b.load(Ordering::Acquire), 1);
    host_b.close(ByeReason::Normal).expect("close b");

    // 场景 C：等待期收到 pause_media（tools_only）→ 零管线构造直接进暂停态
    let (inj_c, _) = RecordingInjector::new();
    let mut transport_c = MockTransport::new();
    transport_c.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let mut host_c = HostSession::with_parts(
        host_cfg(Box::new(inj_c)),
        Box::new(transport_c),
        fake_capture(FakeContent::Static),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts c");
    host_c.set_defer_initial_pipeline_start(true);
    let builds_c = Arc::new(AtomicU32::new(0));
    let builds_c_cb = Arc::clone(&builds_c);
    host_c.set_pipeline_factory_for(Box::new(move |pcfg| {
        builds_c_cb.fetch_add(1, Ordering::AcqRel);
        let cap = FakeBackend::new(FakeBackendConfig {
            display: DisplayInfo {
                id: DisplayId(0),
                resolution: pcfg.resolution,
                scale: 1.0,
                hdr: false,
            },
            fps: pcfg.fps,
            content: FakeContent::Static,
            dirty_rect: None,
        })?;
        let enc = FakeEncoder::new(EncoderConfig {
            codec: pcfg.codec,
            resolution: pcfg.resolution,
            fps: pcfg.fps,
            bitrate_bps: pcfg.bitrate_bps,
            ..EncoderConfig::default()
        })?;
        HostPipeline::with_backends_paced(pcfg.clone(), Box::new(cap), Box::new(enc), true)
    }));
    host_c.handshake().expect("handshake c");
    host_c.pause_media();
    assert!(!host_c.is_initial_pipeline_pending());
    assert!(host_c.is_media_paused());
    assert!(!host_c.has_pipeline());
    assert_eq!(
        builds_c.load(Ordering::Acquire),
        0,
        "tools_only 在等待期进入 pause_media 不得构造任何视频管线"
    );
    host_c.close(ByeReason::Normal).expect("close c");
}

#[test]
fn fallback_from_5k_hevc_to_h264_clamps_resolution_and_updates_negotiated() {
    use rc_types::{DisplayId, Resolution};
    let (inj, _) = RecordingInjector::new();
    let mut transport = MockTransport::new();
    let mut c = caps();
    c.width = 5120;
    c.height = 2880;
    c.fps = 60;
    transport.deliver_reliable(&hello_msg(c, proto::AuthMethod::None));

    let mut cfg = host_cfg(Box::new(inj));
    cfg.caps.width = 5120;
    cfg.caps.height = 2880;
    cfg.caps.fps = 60;
    let mut host = HostSession::with_parts(
        cfg,
        Box::new(transport),
        fake_capture(FakeContent::Static),
        fake_encoder(),
        zero_clock(),
    )
    .expect("with_parts");
    host.set_defer_initial_pipeline_start(true);

    let seen: Arc<std::sync::Mutex<Vec<(rc_encode::Codec, Resolution)>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_cb = Arc::clone(&seen);
    host.set_pipeline_factory_for(Box::new(move |pcfg| {
        seen_cb.lock().unwrap().push((pcfg.codec, pcfg.resolution));
        if pcfg.codec == rc_encode::Codec::Hevc {
            return Err(Error::Encoder(
                "VTCompressionSessionCreate(Hevc) 失败: OSStatus -12908".into(),
            ));
        }
        assert!(
            pcfg.resolution.width <= 4096 && pcfg.resolution.height <= 2304,
            "回退 H.264 时 5K 分辨率必须已钳制到 4096x2304 以内，实际 {:?}",
            pcfg.resolution
        );
        let cap = FakeBackend::new(FakeBackendConfig {
            display: DisplayInfo {
                id: DisplayId(0),
                resolution: pcfg.resolution,
                scale: 1.0,
                hdr: false,
            },
            fps: pcfg.fps,
            content: FakeContent::Static,
            dirty_rect: None,
        })?;
        let enc = FakeEncoder::new(EncoderConfig {
            codec: pcfg.codec,
            resolution: pcfg.resolution,
            fps: pcfg.fps,
            bitrate_bps: pcfg.bitrate_bps,
            ..EncoderConfig::default()
        })?;
        HostPipeline::with_backends_paced(pcfg.clone(), Box::new(cap), Box::new(enc), true)
    }));

    host.handshake().expect("handshake");
    assert!(host.is_initial_pipeline_pending());
    let granted = host
        .reconfigure_stream_with_codec(
            5120,
            2880,
            Some(60),
            Some(Resolution::new(5120, 2880)),
            Some(rc_encode::Codec::Hevc),
        )
        .expect("5K HEVC 失败应自动钳制至 4096x2304 回退 H.264 成功");
    assert_eq!(host.active_codec(), rc_encode::Codec::H264);
    assert_eq!((granted.width, granted.height), (4096, 2304));
    let neg = host.negotiated().expect("negotiated");
    assert_eq!((neg.width, neg.height), (4096, 2304));
    let calls = seen.lock().unwrap();
    assert_eq!(
        *calls,
        vec![
            (rc_encode::Codec::Hevc, Resolution::new(5120, 2880)),
            (rc_encode::Codec::H264, Resolution::new(4096, 2304)),
        ]
    );
    drop(calls);
    host.close(ByeReason::Normal).expect("close");
}

#[test]
fn host_dedups_pending_watchdog_idr_forwarding_and_tracks_reason_buckets() {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct GatedCapture {
        inner: Box<dyn CaptureBackend>,
        emit: Arc<AtomicBool>,
        clock: SessionClock,
    }

    impl CaptureBackend for GatedCapture {
        fn next_frame(&mut self, timeout: Duration) -> Result<Option<rc_capture::CapturedFrame>> {
            if !self.emit.load(Ordering::Acquire) {
                return Ok(None);
            }
            let mut frame = self.inner.next_frame(timeout)?;
            if let Some(ref mut f) = frame {
                f.timestamp = rc_types::Timestamp((self.clock)());
            }
            Ok(frame)
        }
        fn poll_invalidation(&mut self) -> Option<rc_capture::InvalidationReason> {
            self.inner.poll_invalidation()
        }
        fn rebuild(&mut self) -> Result<()> {
            self.inner.rebuild()
        }
        fn display_info(&self) -> DisplayInfo {
            self.inner.display_info()
        }
    }

    let (now, clock) = mutable_clock();
    let emit = Arc::new(AtomicBool::new(true));
    let (inj, _) = RecordingInjector::new();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let mut handle = mock.clone();
    let capture = GatedCapture {
        inner: fake_capture(FakeContent::Dynamic),
        emit: Arc::clone(&emit),
        clock: Arc::clone(&clock),
    };
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(mock),
        Box::new(capture),
        fake_encoder(),
        clock,
    )
    .expect("with_parts");
    host.handshake().expect("handshake");

    // 产出首帧 IDR 与 1 帧 P 帧，随后静屏。
    drive_until_datagram(&mut host, &handle, 400);
    drive_until_datagram(&mut host, &handle, 400);
    emit.store(false, Ordering::Release);

    // 1) 在 < 450ms 内连续收到 3 次 WatchdogStall（模拟对端 10Hz 重试）：
    //    全部计入 rx/fwd[Watchdog]（保持既有转发契约），但仅首次武装递增 idr_requests_armed（防重复打断补丁）。
    for t in [100_000u64, 200_000, 300_000] {
        *now.lock().unwrap() = t;
        handle.deliver_reliable(&ControlMessage::IdrRequest {
            reason: proto::IdrReason::WatchdogStall,
        });
        host.tick(Duration::ZERO).expect("tick pending watchdog");
    }
    assert_eq!(host.idr_requests_received(), 3);
    assert_eq!(host.idr_requests_received_by_reason(), [0, 3, 0]);
    assert_eq!(host.idr_requests_forwarded(), 3);
    assert_eq!(host.idr_requests_forwarded_by_reason(), [0, 3, 0]);
    assert_eq!(host.idr_requests_armed(), 1);
    assert_eq!(host.idr_requests_suppressed_static(), 0);

    // 2) 放行 1 帧消费 pending IDR，再静屏 >= 450ms 收到 WatchdogStall：计入 suppressed_static。
    emit.store(true, Ordering::Release);
    drive_until_datagram(&mut host, &handle, 400);
    emit.store(false, Ordering::Release);
    *now.lock().unwrap() = 800_000;
    handle.deliver_reliable(&ControlMessage::IdrRequest {
        reason: proto::IdrReason::WatchdogStall,
    });
    host.tick(Duration::ZERO).expect("tick suppressed watchdog");
    assert_eq!(host.idr_requests_received(), 4);
    assert_eq!(host.idr_requests_received_by_reason(), [0, 4, 0]);
    assert_eq!(host.idr_requests_forwarded(), 3);
    assert_eq!(host.idr_requests_armed(), 1);
    assert_eq!(host.idr_requests_suppressed_static(), 1);

    // 3) 收到 DecoderNeedKeyframe：独立计入 d 桶且立即武装转发。
    *now.lock().unwrap() = 810_000;
    handle.deliver_reliable(&ControlMessage::IdrRequest {
        reason: proto::IdrReason::DecoderNeedKeyframe,
    });
    host.tick(Duration::ZERO).expect("tick decoder keyframe");
    assert_eq!(host.idr_requests_received_by_reason(), [1, 4, 0]);
    assert_eq!(host.idr_requests_forwarded_by_reason(), [1, 3, 0]);
    assert_eq!(host.idr_requests_armed(), 2);

    host.close(ByeReason::Normal).expect("close");
}
