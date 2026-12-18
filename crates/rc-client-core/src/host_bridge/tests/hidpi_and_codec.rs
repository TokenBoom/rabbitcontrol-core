use super::mock::*;
use super::*;

#[test]
fn compute_hidpi_stream_target_covers_retina_4k_5k_and_non_hidpi() {
    // 14" MBP (1512×982 logical / 3024×1964 backing)
    let mbp14_log = Resolution::new(1512, 982);
    let mbp14_back = Some(Resolution::new(3024, 1964));
    // HEVC / AV1 不再受静态 750M/500M 预算缩放，全刷新率保持 1:1 物理像素直出
    for fps in [60u32, 90, 120, 144] {
        assert_eq!(
            compute_hidpi_stream_target(mbp14_log, mbp14_back, fps, rc_encode::Codec::Hevc),
            Resolution::new(3024, 1964),
            "14\" MBP HEVC@{fps}fps 应保留 1:1 物理像素直出"
        );
    }

    // 16" MBP (1728×1117 / 3456×2234) @120fps HEVC：撤销 750M 静态缩放，保持 1:1 物理像素
    assert_eq!(
        compute_hidpi_stream_target(
            Resolution::new(1728, 1117),
            Some(Resolution::new(3456, 2234)),
            120,
            rc_encode::Codec::Hevc,
        ),
        Resolution::new(3456, 2234)
    );

    // 4K (1920×1080 / 3840×2160) @120fps HEVC：撤销 750M 静态缩放，保持 1:1 物理像素
    assert_eq!(
        compute_hidpi_stream_target(
            Resolution::new(1920, 1080),
            Some(Resolution::new(3840, 2160)),
            120,
            rc_encode::Codec::Hevc,
        ),
        Resolution::new(3840, 2160)
    );

    // 纯 H.264 首连高刷保护：>= 90fps 时自动落回 1× 逻辑分辨率；60fps 保持 1:1（受 4096×2304 硬尺寸限制）
    assert_eq!(
        compute_hidpi_stream_target(mbp14_log, mbp14_back, 60, rc_encode::Codec::H264),
        Resolution::new(3024, 1964)
    );
    for fps in [90u32, 120] {
        assert_eq!(
            compute_hidpi_stream_target(mbp14_log, mbp14_back, fps, rc_encode::Codec::H264),
            mbp14_log,
            "H.264@{fps}fps HiDPI 应触发首连保护回退 1× 逻辑分辨率"
        );
    }

    // 5K Studio Display (2560×1440 logical / 5120×2880 backing)：
    // HEVC 硬尺寸上限 5120×2880 -> 1:1 直出；H.264@60 硬尺寸上限 4096×2304 -> 等比 16px 对齐至 4096×2304
    assert_eq!(
        compute_hidpi_stream_target(
            Resolution::new(2560, 1440),
            Some(Resolution::new(5120, 2880)),
            60,
            rc_encode::Codec::Hevc,
        ),
        Resolution::new(5120, 2880)
    );
    assert_eq!(
        compute_hidpi_stream_target(
            Resolution::new(2560, 1440),
            Some(Resolution::new(5120, 2880)),
            60,
            rc_encode::Codec::H264,
        ),
        Resolution::new(4096, 2304)
    );

    // 6K Pro Display XDR (3008×1692 logical / 6016×3384 backing) @60fps HEVC -> 钳制至硬上限 5120×2880 且 16px 对齐
    let display_6k = compute_hidpi_stream_target(
        Resolution::new(3008, 1692),
        Some(Resolution::new(6016, 3384)),
        60,
        rc_encode::Codec::Hevc,
    );
    assert_eq!(display_6k, Resolution::new(5120, 2880));
    assert_eq!(display_6k.width % 16, 0);
    assert_eq!(display_6k.height % 16, 0);

    // 非 HiDPI (1920×1080 / 1920×1080)、无 backing 与退化输入原样返回
    assert_eq!(
        compute_hidpi_stream_target(
            Resolution::new(1920, 1080),
            Some(Resolution::new(1920, 1080)),
            60,
            rc_encode::Codec::Hevc,
        ),
        Resolution::new(1920, 1080)
    );
    assert_eq!(
        compute_hidpi_stream_target(
            Resolution::new(1920, 1080),
            None,
            60,
            rc_encode::Codec::Hevc,
        ),
        Resolution::new(1920, 1080)
    );
    assert_eq!(
        compute_hidpi_stream_target(
            Resolution::new(0, 0),
            Some(Resolution::new(3024, 1964)),
            60,
            rc_encode::Codec::Hevc,
        ),
        Resolution::new(0, 0)
    );
}

#[test]
fn client_media_caps_and_fps_change_adapt_hidpi_physical_resolution_within_codec_budget() {
    use rc_session::{ClientSession, ClientSessionConfig};

    struct EmptyInput;
    impl rc_input::InputCapture for EmptyInput {
        fn next_events(
            &mut self,
            _timeout: Duration,
        ) -> rc_types::Result<Vec<rc_input::InputEvent>> {
            Ok(Vec::new())
        }
    }

    let updates = Arc::new(BoundedHostUpdateQueue::new(HOST_UPDATE_CHANNEL_CAP));
    let owner_replay = Arc::new(Mutex::new(rc_session::OwnerReplayCache::new()));
    let BuiltUiHost {
        mut host,
        clock,
        clock_anchor,
        ..
    } = build_host_session(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        None,
        rc_session::auth::DEFAULT_AUTH_TIMEOUT_US,
        false,
        false,
        true,
        true,
        None,
        owner_replay,
        Arc::new(Mutex::new(rc_session::AuthRateLimiter::new())),
        Box::new(AutoApprover),
        Arc::clone(&updates),
    )
    .expect("build_host_session");
    // 模拟被控端系统当前逻辑分辨率 1512×982（如 14" MacBook Pro 默认缩放）
    host.update_caps_resolution(1512, 982);
    let addr = host.local_addr().expect("local_addr");

    let stop_flag = Arc::new(AtomicBool::new(false));
    let t_stop = Arc::clone(&stop_flag);
    let t_updates = Arc::clone(&updates);
    let t_anchor = clock_anchor.clone();
    let host_thread = thread::spawn(move || {
        t_anchor.reset_pending();
        host.accept_and_handshake(Duration::from_secs(5))
            .expect("accept_and_handshake");
        drive_ui_host_session_with_media_override(
            &mut host,
            &clock,
            Some(&t_anchor),
            &t_updates,
            &AtomicU64::new(0),
            0,
            &AtomicU64::new(0),
            0,
            &AtomicBool::new(false),
            &t_stop,
            &AtomicU8::new(ByeReason::Normal as u8),
            HostTransportKind::Lan,
            false,
            false,
            &AtomicU64::new(0),
            None,
            &mut PersistentOwnerTerminals::new(),
            Arc::new(Mutex::new(None)),
            Arc::new(RwLock::new(None)),
            &AtomicBool::new(true),
            None,
            None,
            Instant::now(),
            TestHostMediaOverride {
                native_res: Resolution::new(1512, 982),
                max_res: Resolution::new(3024, 1964),
                auto_hidpi: true,
                hevc_available: true,
                encode_caps: rc_pipeline::default_codec_capabilities(true),
                platform: None,
            },
        )
    });

    let mut ccfg = ClientSessionConfig::new(
        addr,
        SessionParams {
            width: 0,
            height: 0,
            fps: 60,
            bitrate_bps: 30_000_000,
        },
        7789,
        Box::new(EmptyInput),
    );
    ccfg.handshake_timeout = Duration::from_secs(3);
    ccfg.connect_timeout = Duration::from_secs(3);
    ccfg.auth = rc_session::auth::ClientAuthConfig::default();
    let cclock: SessionClock = Arc::new(|| 0);
    let mut client =
        ClientSession::new_client_only(ccfg, test_ca_pem(), TEST_SERVER_NAME, Arc::clone(&cclock))
            .expect("client new");
    let negotiated = client.connect_and_handshake().expect("client handshake");
    assert_eq!((negotiated.width, negotiated.height), (1512, 982));

    // 1) HiDPI 物理像素 3024×1964 + ClientMediaCaps(HEVC) -> 自动升级为 3024×1964（1:1 物理像素），
    //    同时 display_width=1512, display_height=982, display_hidpi=true。
    let caps_msg = display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
        decode_caps: rc_pipeline::default_codec_capabilities(true),
        refinement_caps: None,
        pref: crate::codec_selector::CodecSelectionPref::OfficeClear,
        supports_ext_codec_flags: true,
        supports_window_mode: false,
        max_window_streams: 0,
        supports_unicode_text_input: false,
        supports_app_audio: false,
        supports_window_notifications: false,
        supports_window_file_drop: false,
        codec_choice_v1: Default::default(),
        supports_clock_wrap: false,
        initial_mouse_mode: None,
    })
    .expect("encode ClientMediaCaps");
    client
        .send_tool_message(TOOL_CHANNEL_DISPLAY_CTRL, caps_msg)
        .expect("send ClientMediaCaps");

    let mut saw_hidpi_hevc_60 = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !saw_hidpi_hevc_60 {
        let _ = client.tick(Duration::from_millis(10), Instant::now());
        for (ch, payload) in client.drain_tool_messages() {
            if ch == TOOL_CHANNEL_DISPLAY_CTRL {
                if let Some(DisplayControlMsg::Capabilities {
                    current_width,
                    current_height,
                    current_codec,
                    native_width,
                    native_height,
                    display_width,
                    display_height,
                    display_hidpi,
                    ..
                }) = display_ctrl::decode_display_ctrl(&payload)
                {
                    assert_eq!((native_width, native_height), (1512, 982));
                    assert_eq!(
                        (display_width, display_height, display_hidpi),
                        (1512, 982, true)
                    );
                    if current_codec.as_deref() == Some("hevc")
                        && (current_width, current_height) == (3024, 1964)
                    {
                        saw_hidpi_hevc_60 = true;
                    }
                }
            }
        }
    }
    assert!(
        saw_hidpi_hevc_60,
        "HiDPI 3024×1964 + ClientMediaCaps(HEVC)@60fps 应自动升级为 3024×1964"
    );

    // 2) 切到 120fps 时在 HEVC 750M px/s 高刷甜点预算内保留 1:1 原生 3024×1964（<= 750_000_000 / 120）而不改系统逻辑分辨率。
    let set_fps = display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetStream {
        width: 0,
        height: 0,
        fps: 120,
        codec: None,
    })
    .expect("encode SetStream");
    client
        .send_tool_message(TOOL_CHANNEL_DISPLAY_CTRL, set_fps)
        .expect("send SetStream");

    let expected_hevc_120 = compute_hidpi_stream_target(
        Resolution::new(1512, 982),
        Some(Resolution::new(3024, 1964)),
        120,
        rc_encode::Codec::Hevc,
    );
    assert_eq!(expected_hevc_120, Resolution::new(3024, 1964));
    let mut saw_hevc_120 = false;
    let deadline2 = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline2 && !saw_hevc_120 {
        let _ = client.tick(Duration::from_millis(10), Instant::now());
        for (ch, payload) in client.drain_tool_messages() {
            if ch == TOOL_CHANNEL_DISPLAY_CTRL {
                if let Some(DisplayControlMsg::Capabilities {
                    current_width,
                    current_height,
                    current_fps,
                    current_codec,
                    display_width,
                    display_height,
                    display_hidpi,
                    ..
                }) = display_ctrl::decode_display_ctrl(&payload)
                {
                    assert_eq!(
                        (display_width, display_height, display_hidpi),
                        (1512, 982, true)
                    );
                    if current_fps == 120 && current_codec.as_deref() == Some("hevc") {
                        assert_eq!((current_width, current_height), (3024, 1964));
                        assert!(
                            u64::from(current_width) * u64::from(current_height)
                                <= display_ctrl::HEVC_HIGH_REFRESH_MAX_PIXEL_RATE / 120
                        );
                        saw_hevc_120 = true;
                    }
                }
            }
        }
    }
    assert!(
        saw_hevc_120,
        "切到 120fps 后应维持在 HEVC 750M px/s 高刷甜点预算内（14\" MBP 保留 1:1 3024×1964）并保持逻辑分辨率 1512×982"
    );

    // 3) 切到 H.264@120fps 时按 280M px/s 预算适配。
    let set_h264 = display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetCodec {
        codec: "h264".to_string(),
    })
    .expect("encode SetCodec(h264)");
    client
        .send_tool_message(TOOL_CHANNEL_DISPLAY_CTRL, set_h264)
        .expect("send SetCodec(h264)");

    let expected_h264_120 = compute_hidpi_stream_target(
        Resolution::new(1512, 982),
        Some(Resolution::new(3024, 1964)),
        120,
        rc_encode::Codec::H264,
    );
    let mut saw_h264_120 = false;
    let deadline3 = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline3 && !saw_h264_120 {
        let _ = client.tick(Duration::from_millis(10), Instant::now());
        for (ch, payload) in client.drain_tool_messages() {
            if ch == TOOL_CHANNEL_DISPLAY_CTRL {
                if let Some(DisplayControlMsg::Capabilities {
                    current_width,
                    current_height,
                    current_fps,
                    current_codec,
                    display_width,
                    display_height,
                    display_hidpi,
                    ..
                }) = display_ctrl::decode_display_ctrl(&payload)
                {
                    assert_eq!(
                        (display_width, display_height, display_hidpi),
                        (1512, 982, true)
                    );
                    if current_fps == 120 && current_codec.as_deref() == Some("h264") {
                        assert_eq!(
                            (current_width, current_height),
                            (expected_h264_120.width, expected_h264_120.height)
                        );
                        assert!(
                            u64::from(current_width) * u64::from(current_height)
                                <= 280_000_000 / 120
                        );
                        saw_h264_120 = true;
                    }
                }
            }
        }
    }
    assert!(
        saw_h264_120,
        "H.264@120fps 应按 280M px/s 预算适配并保持逻辑分辨率 1512×982"
    );

    let _ = client.close(ByeReason::Normal);
    stop_flag.store(true, Ordering::Release);
    let _ = host_thread.join();
}

#[test]
fn hidpi_set_privacy_mode_mouse_mode_and_media_resume_rescale_on_hevc_fallback() {
    let expected_h264_90 = compute_hidpi_stream_target(
        Resolution::new(1512, 982),
        Some(Resolution::new(3024, 1964)),
        90,
        rc_encode::Codec::H264,
    );
    assert_eq!(expected_h264_90, Resolution::new(1512, 982));

    let send_client_hevc_caps =
        |in_tx: &mpsc::Sender<NetEvent>, out_rx: &mpsc::Receiver<Vec<u8>>| -> u64 {
            let _init = recv_display_ctrl_until(out_rx, Duration::from_secs(2), |m| {
                matches!(m, DisplayControlMsg::Capabilities { .. })
            });
            send_display_ctrl_event(
                in_tx,
                &DisplayControlMsg::ClientMediaCaps {
                    decode_caps: rc_pipeline::default_codec_capabilities(true),
                    refinement_caps: None,
                    pref: crate::codec_selector::CodecSelectionPref::OfficeClear,
                    supports_ext_codec_flags: true,
                    supports_window_mode: false,
                    max_window_streams: 0,
                    supports_unicode_text_input: false,
                    supports_app_audio: false,
                    supports_window_notifications: false,
                    supports_window_file_drop: false,
                    codec_choice_v1: Default::default(),
                    supports_clock_wrap: false,
                    initial_mouse_mode: None,
                },
            );
            let msgs = recv_display_ctrl_until(out_rx, Duration::from_secs(2), |m| {
                matches!(
                    m,
                    DisplayControlMsg::Capabilities {
                        current_width: 3024,
                        current_height: 1964,
                        current_codec: Some(c),
                        ..
                    } if c == "hevc"
                )
            });
            msgs.into_iter()
                .rev()
                .find_map(|m| match m {
                    DisplayControlMsg::Capabilities {
                        codec_generation, ..
                    } => Some(codec_generation),
                    _ => None,
                })
                .expect("expected HEVC 3024x1964 Capabilities")
        };

    // 1) SetPrivacyMode (on + off) HEVC -> H.264@90fps 运行时回退必须落回 1× 逻辑分辨率保护
    {
        let clock: SessionClock = Arc::new(|| 10_000);
        let fail_hevc = Arc::new(AtomicBool::new(false));
        let (host, in_tx, out_rx) = build_hidpi_channel_host(
            Arc::clone(&clock),
            1512,
            982,
            90,
            144,
            Arc::clone(&fail_hevc),
        );
        let platform_mock = TestHostPlatformMock::new(
            Resolution::new(1512, 982),
            Resolution::new(3024, 1964),
            Vec::new(),
        );
        let (stop_flag, driver) = spawn_hidpi_channel_driver(
            host,
            clock,
            TestHostMediaOverride {
                native_res: Resolution::new(1512, 982),
                max_res: Resolution::new(3024, 1964),
                auto_hidpi: true,
                hevc_available: true,
                encode_caps: rc_pipeline::default_codec_capabilities(true),
                platform: Some(platform_mock),
            },
        );

        let gen_hevc = send_client_hevc_caps(&in_tx, &out_rx);

        // 开启防窥幕布时强制 HEVC 构码失败回退 H.264
        fail_hevc.store(true, Ordering::Release);
        send_display_ctrl_event(
            &in_tx,
            &DisplayControlMsg::SetPrivacyMode {
                mode: "privacy".to_string(),
                preset: "preset-1".to_string(),
                custom_image_base64: None,
            },
        );
        let msgs_on = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
            matches!(m, DisplayControlMsg::PrivacyState { .. })
        });
        assert!(msgs_on.iter().any(|m| matches!(
            m,
            DisplayControlMsg::PrivacyState {
                mode,
                supported: true,
                ..
            } if mode == "privacy"
        )));
        assert!(
            msgs_on.iter().any(|m| matches!(
                m,
                DisplayControlMsg::Capabilities {
                    current_width,
                    current_height,
                    current_codec: Some(c),
                    supported_codecs,
                    codec_generation,
                    ..
                } if c == "h264"
                    && (*current_width, *current_height) == (expected_h264_90.width, expected_h264_90.height)
                    && !supported_codecs.iter().any(|s| s == "hevc")
                    && *codec_generation > gen_hevc
            )),
            "SetPrivacyMode(on) HEVC fallback at 90fps must apply H.264 1x logical guard: {msgs_on:?}"
        );

        // 恢复 HEVC 3024x1964 后再测试 SetPrivacyMode(off) 时触发 HEVC 回退
        fail_hevc.store(false, Ordering::Release);
        send_display_ctrl_event(
            &in_tx,
            &DisplayControlMsg::SetCodec {
                codec: "hevc".to_string(),
            },
        );
        let _ = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
            matches!(
                m,
                DisplayControlMsg::Capabilities {
                    current_width: 3024,
                    current_height: 1964,
                    current_codec: Some(c),
                    ..
                } if c == "hevc"
            )
        });

        fail_hevc.store(true, Ordering::Release);
        send_display_ctrl_event(
            &in_tx,
            &DisplayControlMsg::SetPrivacyMode {
                mode: "off".to_string(),
                preset: "preset-1".to_string(),
                custom_image_base64: None,
            },
        );
        let msgs_off = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
            matches!(
                m,
                DisplayControlMsg::Capabilities {
                    current_codec: Some(c),
                    ..
                } if c == "h264"
            )
        });
        assert!(
            msgs_off.iter().any(|m| matches!(
                m,
                DisplayControlMsg::Capabilities {
                    current_width,
                    current_height,
                    current_codec: Some(c),
                    ..
                } if c == "h264"
                    && (*current_width, *current_height) == (expected_h264_90.width, expected_h264_90.height)
            )),
            "SetPrivacyMode(off) HEVC fallback at 90fps must apply H.264 1x logical guard: {msgs_off:?}"
        );

        stop_flag.store(true, Ordering::Release);
        let _ = driver.join();
    }

    // 2) SetMouseMode HEVC -> H.264@90fps 运行时回退必须落回 1× 逻辑分辨率保护
    {
        let clock: SessionClock = Arc::new(|| 10_000);
        let fail_hevc = Arc::new(AtomicBool::new(false));
        let (host, in_tx, out_rx) = build_hidpi_channel_host(
            Arc::clone(&clock),
            1512,
            982,
            90,
            144,
            Arc::clone(&fail_hevc),
        );
        let (stop_flag, driver) = spawn_hidpi_channel_driver(
            host,
            clock,
            TestHostMediaOverride {
                native_res: Resolution::new(1512, 982),
                max_res: Resolution::new(3024, 1964),
                auto_hidpi: true,
                hevc_available: true,
                encode_caps: rc_pipeline::default_codec_capabilities(true),
                platform: None,
            },
        );

        let gen_hevc = send_client_hevc_caps(&in_tx, &out_rx);
        fail_hevc.store(true, Ordering::Release);
        send_display_ctrl_event(
            &in_tx,
            &DisplayControlMsg::SetMouseMode {
                mode: "remote".to_string(),
            },
        );
        let msgs = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
            matches!(m, DisplayControlMsg::MouseModeState { .. })
        });
        assert!(msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::MouseModeState { mode } if mode == "remote"
        )));
        assert!(
            msgs.iter().any(|m| matches!(
                m,
                DisplayControlMsg::Capabilities {
                    current_width,
                    current_height,
                    current_codec: Some(c),
                    codec_generation,
                    ..
                } if c == "h264"
                    && (*current_width, *current_height) == (expected_h264_90.width, expected_h264_90.height)
                    && *codec_generation > gen_hevc
            )),
            "SetMouseMode HEVC fallback at 90fps must apply H.264 1x logical guard: {msgs:?}"
        );

        stop_flag.store(true, Ordering::Release);
        let _ = driver.join();
    }

    // 3) SetMediaPaused(false) 恢复流时 HEVC -> H.264@90fps 运行时回退必须落回 1× 逻辑分辨率保护
    {
        let clock: SessionClock = Arc::new(|| 10_000);
        let fail_hevc = Arc::new(AtomicBool::new(false));
        let (host, in_tx, out_rx) = build_hidpi_channel_host(
            Arc::clone(&clock),
            1512,
            982,
            90,
            144,
            Arc::clone(&fail_hevc),
        );
        let (stop_flag, driver) = spawn_hidpi_channel_driver(
            host,
            clock,
            TestHostMediaOverride {
                native_res: Resolution::new(1512, 982),
                max_res: Resolution::new(3024, 1964),
                auto_hidpi: true,
                hevc_available: true,
                encode_caps: rc_pipeline::default_codec_capabilities(true),
                platform: None,
            },
        );

        let gen_hevc = send_client_hevc_caps(&in_tx, &out_rx);
        send_display_ctrl_event(&in_tx, &DisplayControlMsg::SetMediaPaused { paused: true });
        let paused_msgs = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
            matches!(m, DisplayControlMsg::MediaState { paused: true })
        });
        assert!(paused_msgs
            .iter()
            .any(|m| matches!(m, DisplayControlMsg::MediaState { paused: true })));

        fail_hevc.store(true, Ordering::Release);
        send_display_ctrl_event(&in_tx, &DisplayControlMsg::SetMediaPaused { paused: false });
        let resumed_msgs = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
            matches!(m, DisplayControlMsg::MediaState { paused: false })
        });
        assert!(
            resumed_msgs.iter().any(|m| matches!(
                m,
                DisplayControlMsg::Capabilities {
                    current_width,
                    current_height,
                    current_codec: Some(c),
                    supported_codecs,
                    codec_generation,
                    ..
                } if c == "h264"
                    && (*current_width, *current_height) == (expected_h264_90.width, expected_h264_90.height)
                    && !supported_codecs.iter().any(|s| s == "hevc")
                    && *codec_generation > gen_hevc
            )),
            "SetMediaPaused(false) HEVC fallback at 90fps must apply H.264 1x logical guard: {resumed_msgs:?}"
        );

        stop_flag.store(true, Ordering::Release);
        let _ = driver.join();
    }
}

#[test]
fn hidpi_codec_decode_failed_rescales_hevc_to_h264_budget() {
    let clock: SessionClock = Arc::new(|| 10_000);
    let fail_hevc = Arc::new(AtomicBool::new(false));
    let (host, in_tx, out_rx) =
        build_hidpi_channel_host(Arc::clone(&clock), 1512, 982, 90, 144, fail_hevc);
    let (stop_flag, driver) = spawn_hidpi_channel_driver(
        host,
        clock,
        TestHostMediaOverride {
            native_res: Resolution::new(1512, 982),
            max_res: Resolution::new(3024, 1964),
            auto_hidpi: true,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: None,
        },
    );

    let _init = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(m, DisplayControlMsg::Capabilities { .. })
    });
    send_display_ctrl_event(
        &in_tx,
        &DisplayControlMsg::ClientMediaCaps {
            decode_caps: rc_pipeline::default_codec_capabilities(true),
            refinement_caps: None,
            pref: crate::codec_selector::CodecSelectionPref::OfficeClear,
            supports_ext_codec_flags: true,
            supports_window_mode: false,
            max_window_streams: 0,
            supports_unicode_text_input: false,
            supports_app_audio: false,
            supports_window_notifications: false,
            supports_window_file_drop: false,
            codec_choice_v1: Default::default(),
            supports_clock_wrap: false,
            initial_mouse_mode: None,
        },
    );
    let expected_hevc_90 = compute_hidpi_stream_target(
        Resolution::new(1512, 982),
        Some(Resolution::new(3024, 1964)),
        90,
        rc_encode::Codec::Hevc,
    );
    let hevc_msgs = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_width,
                current_height,
                current_fps: 90,
                current_codec: Some(c),
                ..
            } if c == "hevc"
                && (*current_width, *current_height) == (expected_hevc_90.width, expected_hevc_90.height)
        )
    });
    let hevc_gen = hevc_msgs
        .iter()
        .rev()
        .find_map(|m| match m {
            DisplayControlMsg::Capabilities {
                codec_generation, ..
            } => Some(*codec_generation),
            _ => None,
        })
        .expect("expected HEVC@90fps Capabilities");

    let expected_h264_90 = compute_hidpi_stream_target(
        Resolution::new(1512, 982),
        Some(Resolution::new(3024, 1964)),
        90,
        rc_encode::Codec::H264,
    );
    assert!(expected_h264_90.width < expected_hevc_90.width);
    assert!(expected_h264_90.height < expected_hevc_90.height);
    assert!(
        u64::from(expected_h264_90.width) * u64::from(expected_h264_90.height) <= 280_000_000 / 90
    );

    send_display_ctrl_event(
        &in_tx,
        &DisplayControlMsg::CodecDecodeFailed {
            codec: "hevc".to_string(),
            generation: hevc_gen,
            reason: "decoder failed on 90fps hevc".to_string(),
        },
    );
    let fb_msgs = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_codec: Some(c),
                ..
            } if c == "h264"
        )
    });
    assert!(
        fb_msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_width,
                current_height,
                current_fps: 90,
                current_codec: Some(c),
                supported_codecs,
                codec_generation,
                ..
            } if c == "h264"
                && (*current_width, *current_height) == (expected_h264_90.width, expected_h264_90.height)
                && !supported_codecs.iter().any(|s| s == "hevc")
                && *codec_generation == hevc_gen + 1
        )),
        "CodecDecodeFailed(hevc) must rescale HiDPI stream into H.264 280M px/s budget: {fb_msgs:?}"
    );

    stop_flag.store(true, Ordering::Release);
    let _ = driver.join();
}

#[test]
fn host_bridge_client_media_caps_and_codec_decode_failed_generation_handling() {
    let clock: SessionClock = Arc::new(|| 10_000);
    let (mut host, in_tx, out_rx, _out_dgrams) = build_streaming_channel_host(Arc::clone(&clock));
    let audio_mgr = HostAudioManager::with_creator(
        false,
        None,
        Arc::new(|| Ok(Box::new(rc_audio::FakeAudioCapture::new()))),
    );
    let stop_flag = Arc::new(AtomicBool::new(false));
    let t_stop = Arc::clone(&stop_flag);
    let t_clock = Arc::clone(&clock);
    let driver = thread::spawn(move || {
        let updates = BoundedHostUpdateQueue::new(HOST_UPDATE_CHANNEL_CAP);
        let pw_ver = AtomicU64::new(0);
        let cfg_ver = AtomicU64::new(0);
        let disc = AtomicBool::new(false);
        let close_reason = AtomicU8::new(ByeReason::Normal as u8);
        let lock_cnt = AtomicU64::new(0);
        let mut owner_terms = PersistentOwnerTerminals::new();
        let wake_guard: SharedWakeGuard = Arc::new(Mutex::new(None));
        let ft_dir: SharedFileTransferDir = Arc::new(RwLock::new(None));
        let allow_assist_ft = AtomicBool::new(true);
        drive_ui_host_session_with_audio(
            &mut host,
            &t_clock,
            None,
            &updates,
            &pw_ver,
            0,
            &cfg_ver,
            0,
            &disc,
            &t_stop,
            &close_reason,
            HostTransportKind::Lan,
            false,
            false,
            &lock_cnt,
            None,
            &mut owner_terms,
            wake_guard,
            ft_dir,
            &allow_assist_ft,
            None,
            None,
            Instant::now(),
            audio_mgr,
            None,
        )
    });

    // 1) 初始 Capabilities 必须携带 supports_ext_codec_flags=true、codec_generation=1 及非空 encode_caps/decode_caps。
    let init_msgs = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(m, DisplayControlMsg::Capabilities { .. })
    });
    let init_gen = init_msgs
        .iter()
        .find_map(|m| match m {
            DisplayControlMsg::Capabilities {
                supports_ext_codec_flags,
                codec_generation,
                encode_caps,
                decode_caps,
                ..
            } => {
                assert!(
                    *supports_ext_codec_flags,
                    "新版被控端必须声明 supports_ext_codec_flags=true"
                );
                assert!(!encode_caps.is_empty());
                assert!(!decode_caps.is_empty());
                Some(*codec_generation)
            }
            _ => None,
        })
        .expect("must receive initial Capabilities");
    assert_eq!(init_gen, 1);

    // 2) 发送 supports_ext_codec_flags=false 的 ClientMediaCaps：不启用 AV1 且正常回传 Capabilities。
    send_display_ctrl_event(
        &in_tx,
        &DisplayControlMsg::ClientMediaCaps {
            decode_caps: rc_pipeline::default_codec_capabilities(true),
            refinement_caps: None,
            pref: crate::codec_selector::CodecSelectionPref::OfficeClear,
            supports_ext_codec_flags: false,
            supports_window_mode: false,
            max_window_streams: 0,
            supports_unicode_text_input: false,
            supports_app_audio: false,
            supports_window_notifications: false,
            supports_window_file_drop: false,
            codec_choice_v1: Default::default(),
            supports_clock_wrap: false,
            initial_mouse_mode: None,
        },
    );
    let caps_after_client = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(m, DisplayControlMsg::Capabilities { .. })
    });
    let cur_gen = caps_after_client
        .iter()
        .find_map(|m| match m {
            DisplayControlMsg::Capabilities {
                current_codec,
                codec_generation,
                ..
            } => {
                assert_ne!(
                    current_codec.as_deref(),
                    Some("av1"),
                    "supports_ext_codec_flags=false 时绝不允许启用 AV1"
                );
                Some(*codec_generation)
            }
            _ => None,
        })
        .expect("must emit Capabilities after ClientMediaCaps");

    // 3) 发送过期 generation 的 CodecDecodeFailed：必须被忽略（不产生新 Capabilities 递增）。
    send_display_ctrl_event(
        &in_tx,
        &DisplayControlMsg::CodecDecodeFailed {
            codec: "av1".to_string(),
            generation: cur_gen + 99,
            reason: "stale generation".to_string(),
        },
    );
    let stale_msgs = recv_display_ctrl_until(&out_rx, Duration::from_millis(120), |m| {
        matches!(m, DisplayControlMsg::Capabilities { .. })
    });
    assert!(
        stale_msgs
            .iter()
            .all(|m| !matches!(m, DisplayControlMsg::Capabilities { .. })),
        "过期 generation 的 CodecDecodeFailed 不得触发降级重推: {stale_msgs:?}"
    );

    // 4) 发送不匹配 active_codec（当前 H.264）的 CodecDecodeFailed(hevc)：按严格回声拦截被忽略。
    send_display_ctrl_event(
        &in_tx,
        &DisplayControlMsg::CodecDecodeFailed {
            codec: "hevc".to_string(),
            generation: cur_gen,
            reason: "mismatched codec echo".to_string(),
        },
    );
    let mismatch_msgs = recv_display_ctrl_until(&out_rx, Duration::from_millis(120), |m| {
        matches!(m, DisplayControlMsg::Capabilities { .. })
    });
    assert!(
        mismatch_msgs
            .iter()
            .all(|m| !matches!(m, DisplayControlMsg::Capabilities { .. })),
        "与当前 active_codec 不符的 CodecDecodeFailed 必须忽略: {mismatch_msgs:?}"
    );

    // 5) 发送匹配当前 active_codec=h264 且匹配 generation 的 CodecDecodeFailed：
    //    保持 H.264（绝不反向升级至 HEVC）且因 active_codec 未变更不虚增 codec_generation，回推权威 Capabilities。
    send_display_ctrl_event(
        &in_tx,
        &DisplayControlMsg::CodecDecodeFailed {
            codec: "h264".to_string(),
            generation: cur_gen,
            reason: "simulated h264 decode failure".to_string(),
        },
    );
    let fb_msgs = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(m, DisplayControlMsg::Capabilities { .. })
    });
    assert!(
        fb_msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_codec: Some(c),
                codec_generation,
                ..
            } if c == "h264" && *codec_generation == cur_gen
        )),
        "H.264 兜底态收到匹配 CodecDecodeFailed 应保持 h264 且不虚增 generation: {fb_msgs:?}"
    );

    stop_flag.store(true, Ordering::Release);
    let _ = driver.join().expect("join host driver");
}

#[test]
fn hidpi_120fps_clamps_to_negotiated_codec_hard_dimensions_only() {
    let clock: SessionClock = Arc::new(|| 10_000);
    let fail_hevc = Arc::new(AtomicBool::new(false));
    let (host, in_tx, out_rx) =
        build_hidpi_channel_host(Arc::clone(&clock), 1512, 982, 120, 120, fail_hevc);
    let (stop_flag, driver) = spawn_hidpi_channel_driver(
        host,
        clock,
        TestHostMediaOverride {
            native_res: Resolution::new(1512, 982),
            max_res: Resolution::new(3024, 1964),
            auto_hidpi: true,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: None,
        },
    );
    let _init = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(m, DisplayControlMsg::Capabilities { .. })
    });

    // 即使对端声明 max_pixel_rate = 600M，只要硬尺寸上限覆盖 3024×1964，HEVC@120 也不再静态降采样；
    // 仅当对端声明更低的编码/解码硬尺寸上限（如 2560×1600）时才按比例缩放到 16px 对齐。
    let mut dim_capped_caps = rc_pipeline::default_codec_capabilities(true);
    for cap in &mut dim_capped_caps {
        if cap.codec == rc_encode::Codec::Hevc {
            cap.max_width = 2560;
            cap.max_height = 1600;
            cap.max_pixel_rate = 600_000_000;
        }
    }
    send_display_ctrl_event(
        &in_tx,
        &DisplayControlMsg::ClientMediaCaps {
            decode_caps: dim_capped_caps,
            refinement_caps: None,
            pref: crate::codec_selector::CodecSelectionPref::Auto,
            supports_ext_codec_flags: true,
            supports_window_mode: false,
            max_window_streams: 0,
            supports_unicode_text_input: false,
            supports_app_audio: false,
            supports_window_notifications: false,
            supports_window_file_drop: false,
            codec_choice_v1: Default::default(),
            supports_clock_wrap: false,
            initial_mouse_mode: None,
        },
    );

    let expected_capped = compute_hidpi_stream_target_with_dims(
        Resolution::new(1512, 982),
        Some(Resolution::new(3024, 1964)),
        120,
        rc_encode::Codec::Hevc,
        Some((2560, 1600)),
    );
    assert_eq!(expected_capped.width % 16, 0);
    assert_eq!(expected_capped.height % 16, 0);
    assert!(expected_capped.width <= 2560 && expected_capped.height <= 1600);
    assert_eq!(
        compute_hidpi_stream_target(
            Resolution::new(1512, 982),
            Some(Resolution::new(3024, 1964)),
            144,
            rc_encode::Codec::Hevc,
        ),
        Resolution::new(3024, 1964),
        "14\" MBP HiDPI 144fps HEVC 不再受 750M 静态预算降采样，保持 1:1 物理像素直出"
    );

    let msgs = recv_display_ctrl_until(&out_rx, Duration::from_secs(2), |m| {
        matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_width,
                current_height,
                current_fps: 120,
                current_codec: Some(c),
                ..
            } if c == "hevc"
                && (*current_width, *current_height) == (expected_capped.width, expected_capped.height)
        )
    });
    assert!(
        msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_width,
                current_height,
                current_codec: Some(c),
                ..
            } if c == "hevc"
                && (*current_width, *current_height) == (expected_capped.width, expected_capped.height)
        )),
        "对端硬尺寸上限 2560×1600 应将 14\" MBP HEVC@120 等比 16px 对齐钳制至 {expected_capped:?}: {msgs:?}"
    );

    stop_flag.store(true, Ordering::Release);
    let _ = driver.join().expect("join host driver");
}

#[test]
fn t1_120hz_fps_clamp_hevc_native_hidpi_hard_dim_cap_and_h264_first_connect_guard() {
    let _ceiling_guard = CeilingCleanupGuard::new([]);
    // 1) 120Hz 显示器在配置与会话热切路径面对 144 / 240 / 380 FPS 请求均严格钳制为 120fps。
    {
        let _hz_guard = crate::platform::set_test_display_max_refresh_hz(Some(120));
        let owner_replay = Arc::new(Mutex::new(rc_session::OwnerReplayCache::new()));
        let (cfg, _) = default_host_session_config(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            None,
            rc_session::auth::DEFAULT_AUTH_TIMEOUT_US,
            true,
            true,
            true,
            None,
            owner_replay,
            Arc::new(Mutex::new(rc_session::AuthRateLimiter::new())),
            None,
            Box::new(AutoApprover),
        );
        assert_eq!(
            cfg.caps.fps, 120,
            "120Hz display must cap HostSessionConfig.caps.fps to 120"
        );
        assert_eq!(cfg.pipeline.fps, 120);
    }
    {
        let _hz_guard = crate::platform::set_test_display_max_refresh_hz(Some(120));
        let clock: SessionClock = Arc::new(|| 10_000);
        let fail_hevc = Arc::new(AtomicBool::new(false));
        let (mut host, _in_tx, out_rx) =
            build_hidpi_channel_host(Arc::clone(&clock), 1512, 982, 60, 120, fail_hevc);
        let mut deps = TestSessionLoopDeps::new(clock);
        let platform_mock = TestHostPlatformMock::new(
            Resolution::new(1512, 982),
            Resolution::new(3024, 1964),
            Vec::new(),
        );
        let mut ctx = deps.make_ctx(
            &mut host,
            TestHostMediaOverride {
                native_res: Resolution::new(1512, 982),
                max_res: Resolution::new(3024, 1964),
                auto_hidpi: true,
                hevc_available: true,
                encode_caps: rc_pipeline::default_codec_capabilities(true),
                platform: Some(platform_mock),
            },
        );
        let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

        for req_fps in [144u32, 240, 380] {
            let payload = display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetStream {
                width: 0,
                height: 0,
                fps: req_fps,
                codec: None,
            })
            .expect("encode SetStream");
            ctx.dispatch_display_ctrl_msg(payload);
            let msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
            assert!(
                msgs.iter().any(|m| matches!(
                    m,
                    DisplayControlMsg::Capabilities {
                        current_fps: 120,
                        max_fps: 120,
                        ..
                    }
                )),
                "120Hz display facing SetStream(fps={req_fps}) must strictly clamp to 120fps: {msgs:?}"
            );
            assert_eq!(
                ctx.host.negotiated().map(|n| n.fps),
                Some(120),
                "negotiated fps must remain clamped to 120 for req_fps={req_fps}"
            );
        }
    }

    // 2) HEVC 对 14"/16" MBP、4K@120 与 5K@60 全程保持 1:1 物理像素直出，不再受 750M 静态像素率降采样。
    let hevc_1_to_1_cases = [
        (
            "14\" MBP 3024x1964@120",
            Resolution::new(1512, 982),
            Resolution::new(3024, 1964),
            120u32,
        ),
        (
            "16\" MBP 3456x2234@120",
            Resolution::new(1728, 1117),
            Resolution::new(3456, 2234),
            120u32,
        ),
        (
            "4K 3840x2160@120",
            Resolution::new(1920, 1080),
            Resolution::new(3840, 2160),
            120u32,
        ),
        (
            "5K Studio Display 5120x2880@60",
            Resolution::new(2560, 1440),
            Resolution::new(5120, 2880),
            60u32,
        ),
    ];
    for (label, logical, backing, fps) in hevc_1_to_1_cases {
        let out = compute_hidpi_stream_target(logical, Some(backing), fps, rc_encode::Codec::Hevc);
        assert_eq!(
            out, backing,
            "{label}: HEVC must output 1:1 physical pixels without 750M downscaling"
        );
    }

    // 3) 超出编码器硬尺寸上限（HEVC > 5120×2880、H.264 > 4096×2304）时仍等比缩放并向下对齐至 16px 倍数。
    let hard_cap_cases = [
        (
            "HEVC 6K 6016x3384",
            Resolution::new(3008, 1692),
            Resolution::new(6016, 3384),
            60u32,
            rc_encode::Codec::Hevc,
            (5120u32, 2880u32),
        ),
        (
            "HEVC non-16:9 5600x3200",
            Resolution::new(2800, 1600),
            Resolution::new(5600, 3200),
            60u32,
            rc_encode::Codec::Hevc,
            (5120u32, 2880u32),
        ),
        (
            "H.264 5K 5120x2880",
            Resolution::new(2560, 1440),
            Resolution::new(5120, 2880),
            60u32,
            rc_encode::Codec::H264,
            (4096u32, 2304u32),
        ),
        (
            "H.264 non-exact 4600x2500",
            Resolution::new(2300, 1250),
            Resolution::new(4600, 2500),
            60u32,
            rc_encode::Codec::H264,
            (4096u32, 2304u32),
        ),
    ];
    for (label, logical, backing, fps, codec, (cap_w, cap_h)) in hard_cap_cases {
        let out = compute_hidpi_stream_target(logical, Some(backing), fps, codec);
        assert!(
            out.width <= cap_w && out.height <= cap_h,
            "{label}: output {out:?} exceeds codec hard cap ({cap_w}x{cap_h})"
        );
        assert_eq!(
            out.width % 16,
            0,
            "{label}: width must be 16px-aligned: {out:?}"
        );
        assert_eq!(
            out.height % 16,
            0,
            "{label}: height must be 16px-aligned: {out:?}"
        );
        let orig_ratio = f64::from(backing.width) / f64::from(backing.height);
        let out_ratio = f64::from(out.width) / f64::from(out.height);
        assert!(
            (orig_ratio - out_ratio).abs() < 0.03,
            "{label}: aspect ratio drifted from {orig_ratio:.4} to {out_ratio:.4} ({out:?})"
        );
    }

    // 4) 纯 H.264 对端在 HiDPI >= 90fps 首连时仍触发 1× 逻辑分辨率保护（单测 + SessionLoopCtx 端到端）。
    for fps in [90u32, 120, 144] {
        assert_eq!(
            compute_hidpi_stream_target(
                Resolution::new(1512, 982),
                Some(Resolution::new(3024, 1964)),
                fps,
                rc_encode::Codec::H264,
            ),
            Resolution::new(1512, 982),
            "pure H.264 at {fps}fps on HiDPI must start at 1x logical resolution"
        );
    }
    {
        let clock: SessionClock = Arc::new(|| 10_000);
        let fail_hevc = Arc::new(AtomicBool::new(false));
        let (mut host, _in_tx, out_rx) =
            build_hidpi_channel_host(Arc::clone(&clock), 1512, 982, 120, 120, fail_hevc);
        let mut deps = TestSessionLoopDeps::new(clock);
        let platform_mock = TestHostPlatformMock::new(
            Resolution::new(1512, 982),
            Resolution::new(3024, 1964),
            Vec::new(),
        );
        let mut ctx = deps.make_ctx(
            &mut host,
            TestHostMediaOverride {
                native_res: Resolution::new(1512, 982),
                max_res: Resolution::new(3024, 1964),
                auto_hidpi: true,
                hevc_available: true,
                encode_caps: rc_pipeline::default_codec_capabilities(true),
                platform: Some(platform_mock),
            },
        );
        let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

        let h264_only_caps =
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
                decode_caps: rc_pipeline::default_codec_capabilities(false),
                refinement_caps: None,
                pref: crate::codec_selector::CodecSelectionPref::Auto,
                supports_ext_codec_flags: true,
                supports_window_mode: false,
                max_window_streams: 0,
                supports_unicode_text_input: false,
                supports_app_audio: false,
                supports_window_notifications: false,
                supports_window_file_drop: false,
                codec_choice_v1: Default::default(),
                supports_clock_wrap: false,
                initial_mouse_mode: None,
            })
            .expect("encode h264-only ClientMediaCaps");
        ctx.dispatch_display_ctrl_msg(h264_only_caps);
        let msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
        assert!(
            msgs.iter().any(|m| matches!(
                m,
                DisplayControlMsg::Capabilities {
                    current_width: 1512,
                    current_height: 982,
                    current_fps: 120,
                    current_codec: Some(c),
                    display_hidpi: true,
                    ..
                } if c == "h264"
            )),
            "pure H.264 peer on HiDPI@120fps must stay at 1x logical 1512x982: {msgs:?}"
        );
    }
}

#[test]
fn deferred_initial_pipeline_builds_once_on_client_media_caps_and_falls_back_on_grace_timeout() {
    // 1) ClientMediaCaps(HEVC) 在宽限期内到达：仅构建 1 次 3024x1964 HEVC 管线，零抛弃 H.264。
    let clock: SessionClock = Arc::new(|| 10_000);
    let built = Arc::new(Mutex::new(Vec::<(u32, u32, rc_encode::Codec)>::new()));
    let (mut host, _in_tx, out_rx) = build_deferred_hidpi_channel_host(
        Arc::clone(&clock),
        1512,
        982,
        60,
        60,
        Arc::clone(&built),
    );
    assert!(host.is_initial_pipeline_pending());
    assert!(built.lock().unwrap().is_empty());

    let mut deps = TestSessionLoopDeps::new(Arc::clone(&clock));
    let mut ctx = deps.make_ctx(
        &mut host,
        TestHostMediaOverride {
            native_res: Resolution::new(1512, 982),
            max_res: Resolution::new(3024, 1964),
            auto_hidpi: true,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: None,
        },
    );
    // 等待期间 init_streaming_outbox 不应抢发过期的 1512x982 H.264 Capabilities
    let early_msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert!(
        !early_msgs
            .iter()
            .any(|m| matches!(m, DisplayControlMsg::Capabilities { .. })),
        "pending_initial_pipeline 期间不应提前发出过期 Capabilities: {early_msgs:?}"
    );

    let hevc_caps = display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
        decode_caps: rc_pipeline::default_codec_capabilities(true),
        refinement_caps: None,
        pref: crate::codec_selector::CodecSelectionPref::Auto,
        supports_ext_codec_flags: true,
        supports_window_mode: false,
        max_window_streams: 0,
        supports_unicode_text_input: false,
        supports_app_audio: false,
        supports_window_notifications: false,
        supports_window_file_drop: false,
        codec_choice_v1: Default::default(),
        supports_clock_wrap: false,
        initial_mouse_mode: None,
    })
    .expect("encode ClientMediaCaps");
    ctx.dispatch_display_ctrl_msg(hevc_caps);
    let msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
    assert_eq!(
        *built.lock().unwrap(),
        vec![(3024, 1964, rc_encode::Codec::Hevc)],
        "ClientMediaCaps 到达后必须一次性直建 3024x1964 HEVC，零抛弃 H.264"
    );
    assert!(
        msgs.iter().any(|m| matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_width: 3024,
                current_height: 1964,
                current_codec: Some(c),
                ..
            } if c == "hevc"
        )),
        "首建完成后必须下发最终 Capabilities: {msgs:?}"
    );

    // 2) 老客户端不发 ClientMediaCaps：宽限期到期后自动按默认 1512x982 H.264 兜底起流并下发 Capabilities。
    let built2 = Arc::new(Mutex::new(Vec::<(u32, u32, rc_encode::Codec)>::new()));
    let (mut host2, _in_tx2, out_rx2) = build_deferred_hidpi_channel_host(
        Arc::clone(&clock),
        1512,
        982,
        60,
        60,
        Arc::clone(&built2),
    );
    let mut deps2 = TestSessionLoopDeps::new(clock);
    let mut ctx2 = deps2.make_ctx(
        &mut host2,
        TestHostMediaOverride {
            native_res: Resolution::new(1512, 982),
            max_res: Resolution::new(3024, 1964),
            auto_hidpi: true,
            hevc_available: true,
            encode_caps: rc_pipeline::default_codec_capabilities(true),
            platform: None,
        },
    );
    // 确定性推进截止时间（不依赖真实 sleep）
    ctx2.initial_pipeline_deadline = Some(Instant::now() - Duration::from_millis(1));
    ctx2.poll_deferred_initial_pipeline();
    let msgs2 = flush_and_drain_display_ctrl(&mut ctx2, &out_rx2);
    assert_eq!(
        *built2.lock().unwrap(),
        vec![(1512, 982, rc_encode::Codec::H264)],
        "宽限超时后必须按默认 1512x982 H.264 兜底起流"
    );
    assert!(
        msgs2.iter().any(|m| matches!(
            m,
            DisplayControlMsg::Capabilities {
                current_width: 1512,
                current_height: 982,
                current_codec: Some(c),
                ..
            } if c == "h264"
        )),
        "兜底起流后必须补发 Capabilities: {msgs2:?}"
    );
}
