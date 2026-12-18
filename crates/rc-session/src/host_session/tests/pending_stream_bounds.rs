use super::*;

#[test]
fn sync_pending_stream_bounds_updates_when_initial_pending_or_paused_without_pipeline() {
    let (_now, clock) = mutable_clock();
    let (inj, _) = RecordingInjector::new();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(
        proto::SessionParams {
            width: 2560,
            height: 1600,
            fps: 120,
            bitrate_bps: 20_000_000,
        },
        proto::AuthMethod::None,
    ));
    let mut cfg = host_cfg(Box::new(inj));
    cfg.caps = proto::SessionParams {
        width: 3840,
        height: 2160,
        fps: 380,
        bitrate_bps: 150_000_000,
    };
    let mut host = HostSession::with_parts(
        cfg,
        Box::new(mock),
        fake_capture(FakeContent::Static),
        fake_encoder(),
        clock,
    )
    .expect("host");
    host.set_defer_initial_pipeline_start(true);
    host.handshake().expect("handshake");

    assert!(host.is_initial_pipeline_pending());
    assert!(!host.has_pipeline());

    // 1) 延迟首次建流期间：同步无头虚拟屏 1920x1080@60，覆盖旧握手 2560x1600@120。
    assert!(host.sync_pending_stream_bounds(1921, 1081, 60));
    assert_eq!(
        (host.caps().width, host.caps().height, host.caps().fps),
        (1920, 1080, 60)
    );
    let neg = host.negotiated().expect("negotiated");
    assert_eq!((neg.width, neg.height, neg.fps), (1920, 1080, 60));

    // 2) 退化入参（宽/高 < 2 或 max_fps == 0）必须被拒绝且不改已有值。
    assert!(!host.sync_pending_stream_bounds(0, 1080, 60));
    assert!(!host.sync_pending_stream_bounds(1920, 1, 60));
    assert!(!host.sync_pending_stream_bounds(1920, 1080, 0));
    assert_eq!(
        (host.caps().width, host.caps().height, host.caps().fps),
        (1920, 1080, 60)
    );

    // 3) 超高帧率夹紧至 380fps。
    assert!(host.sync_pending_stream_bounds(1920, 1080, 999));
    assert_eq!(host.caps().fps, 380);

    // 4) 纯工具暂停态（无存活管线）允许同步边界，供后续 resume_media 使用。
    host.pause_media();
    assert!(!host.is_initial_pipeline_pending());
    assert!(host.is_media_paused());
    assert!(host.sync_pending_stream_bounds(2560, 1440, 144));
    let neg2 = host.negotiated().expect("negotiated");
    assert_eq!((neg2.width, neg2.height, neg2.fps), (2560, 1440, 60));
    assert_eq!(
        (host.caps().width, host.caps().height, host.caps().fps),
        (2560, 1440, 144)
    );

    // 5) 恢复出活跃管线后，禁止直接覆盖 caps/negotiated（必须走正式 reconfigure 流程）。
    host.resume_media().expect("resume");
    assert!(host.has_pipeline());
    assert!(!host.sync_pending_stream_bounds(1280, 720, 30));
    let neg3 = host.negotiated().expect("negotiated");
    assert_eq!((neg3.width, neg3.height), (2560, 1440));
    host.close(ByeReason::Normal).expect("close");
}

#[test]
fn sync_pending_stream_bounds_rejects_detached_and_closed_states() {
    // A) Detached（延迟首次建流期间掉线进入重连保持）必须拒绝覆盖。
    let (_now, clock) = mutable_clock();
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
    .expect("host");
    host.set_defer_initial_pipeline_start(true);
    host.set_reconnect(crate::ReconnectConfig::default())
        .expect("reconnect");
    host.handshake().expect("handshake");
    assert!(host.is_initial_pipeline_pending());
    let prev_caps = host.caps();
    let prev_neg = host.negotiated().expect("negotiated");

    handle.deliver(NetEvent::Disconnected {
        reason: "drop".into(),
    });
    let _ = host.tick(Duration::ZERO).expect("tick detached");
    assert_eq!(host.state(), SessionState::Detached);
    assert!(!host.sync_pending_stream_bounds(1280, 720, 60));
    assert_eq!(host.caps(), prev_caps);
    assert_eq!(host.negotiated(), Some(prev_neg));
    host.close(ByeReason::Normal).expect("close");

    // B) Closed（先 pause_media 再 close，media_paused 仍为 true）必须拒绝覆盖。
    let (_now2, clock2) = mutable_clock();
    let (inj2, _) = RecordingInjector::new();
    let mut mock2 = MockTransport::new();
    mock2.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let mut host2 = HostSession::with_parts(
        host_cfg(Box::new(inj2)),
        Box::new(mock2),
        fake_capture(FakeContent::Static),
        fake_encoder(),
        clock2,
    )
    .expect("host2");
    host2.handshake().expect("handshake");
    host2.pause_media();
    assert!(host2.is_media_paused());
    let prev_caps2 = host2.caps();
    let prev_neg2 = host2.negotiated().expect("negotiated");
    host2.close(ByeReason::Normal).expect("close2");
    assert_eq!(host2.state(), SessionState::Closed);
    assert!(!host2.sync_pending_stream_bounds(1280, 720, 60));
    assert_eq!(host2.caps(), prev_caps2);
    assert_eq!(host2.negotiated(), Some(prev_neg2));
}
