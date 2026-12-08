use super::*;

/// P1-1：外部解码代理经 `display_ctrl_rx` 发送 `DisplayControlMsg::WindowRequestIdr { stream_id, reason: 0 }`
/// 时，`process_display_ctrl_commands` 必须拦截并路由到 `ClientSession::request_window_idr`
/// （绝不旁路直写 `pending_display_tx`），置位 `chain_broken = true` 拦截断链后无效 P 帧，
/// 并经单流 `IdrController` 去抖后在 `TOOL_CHANNEL_DISPLAY_CTRL` 发出唯一 `WindowRequestIdr`。
#[test]
fn window_request_idr_routes_through_client_session_and_idr_controller() {
    use rc_proto::{split_frame_with_wire_seq_and_stream, Codec, HeaderFlags};
    use rc_session::TOOL_CHANNEL_DISPLAY_CTRL;
    use rc_types::{FrameKind, FrameSeq, Timestamp};

    let (mut state, transport, _updates, _window_shared, _watch_only) =
        make_test_session_loop(true, false);

    let stream_id = 3u8;
    state.client.register_window_stream(stream_id).unwrap();

    let delivered: Arc<Mutex<Vec<(u8, u64, bool)>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let sink_log = Arc::clone(&delivered);
        state
            .client
            .set_window_frame_sink(Some(Arc::new(move |frame| {
                sink_log
                    .lock()
                    .unwrap()
                    .push((frame.stream_id, frame.frame_seq.0, frame.is_idr));
            })));
    }

    let push_window_frame =
        |transport: &RecordingTransport, seq: u64, wire_seq: u16, kind: FrameKind| {
            let dgrams = split_frame_with_wire_seq_and_stream(
                FrameSeq(seq),
                kind,
                HeaderFlags::empty().with_codec(Codec::H264),
                stream_id,
                Timestamp(10_000 + (seq as u32) * 16_000),
                Timestamp(11_000 + (seq as u32) * 16_000),
                0,
                Some(wire_seq),
                &[0x00, 0x00, 0x00, 0x01, 0x65, seq as u8],
                512,
            );
            let mut evs = transport.events.lock().unwrap();
            for d in dgrams {
                evs.push_back(NetEvent::Datagram(d));
            }
        };

    // 1) 首帧 IDR + 正常 P 帧建立参考链，均成功送达 sink。
    push_window_frame(&transport, 1, 0, FrameKind::Idr);
    push_window_frame(&transport, 2, 1, FrameKind::P);
    let _ = state.tick_streaming();
    assert_eq!(
        *delivered.lock().unwrap(),
        vec![(stream_id, 1, true), (stream_id, 2, false)]
    );

    // 清空建连/握手期历史可靠消息，聚焦本次 WindowRequestIdr 路径。
    transport.sent_reliable.lock().unwrap().clear();
    state.pending_display_tx.clear();

    // 2) 通过 display_ctrl_rx（即 SessionHandle::send_window_ctrl 入口）投递 WindowRequestIdr。
    state
        .display_ctrl_rx
        .push_drop_oldest(DisplayControlMsg::WindowRequestIdr {
            stream_id,
            reason: 0,
        });
    state.process_display_ctrl_commands();

    // 绝不旁路直推 pending_display_tx：此时必须仍为空，等待 client.tick() 驱动 IdrController 产出。
    assert!(
        state.pending_display_tx.is_empty(),
        "WindowRequestIdr 必须经 ClientSession::request_window_idr，不可直写 pending_display_tx"
    );

    // 3) 下一拍 tick_streaming：client.tick -> IdrController::poll -> take_pending_window_idr_requests
    //    -> TOOL_CHANNEL_DISPLAY_CTRL 发出 WindowRequestIdr，且 stats.idr_requests_sent == 1。
    let _ = state.tick_streaming();

    let extract_window_idr_reqs = |transport: &RecordingTransport| -> Vec<(u8, u8)> {
        transport
            .sent_reliable
            .lock()
            .unwrap()
            .iter()
            .filter_map(|raw| match ControlMessage::decode(raw) {
                Ok(ControlMessage::ToolChannel {
                    channel: TOOL_CHANNEL_DISPLAY_CTRL,
                    payload,
                }) => match display_ctrl::decode_display_ctrl(&payload) {
                    Some(DisplayControlMsg::WindowRequestIdr { stream_id, reason }) => {
                        Some((stream_id, reason))
                    }
                    _ => None,
                },
                _ => None,
            })
            .collect()
    };

    assert_eq!(
        extract_window_idr_reqs(&transport),
        vec![(stream_id, 0)],
        "应经 IdrController 在 TOOL_CHANNEL_DISPLAY_CTRL 发出一次 WindowRequestIdr"
    );
    assert_eq!(
        state
            .client
            .window_stream_stats(stream_id)
            .expect("stream stats")
            .idr_requests_sent,
        1,
        "IdrController 必须记录 requests_sent == 1"
    );

    // 4) 验证 ws.chain_broken == true：断链后到达的 P 帧必须被拦截不转发给 sink，
    //    且同拍重复投递 WindowRequestIdr 会被 IdrController InFlight 状态去抖拦截。
    delivered.lock().unwrap().clear();
    transport.sent_reliable.lock().unwrap().clear();
    push_window_frame(&transport, 3, 2, FrameKind::P);
    state
        .display_ctrl_rx
        .push_drop_oldest(DisplayControlMsg::WindowRequestIdr {
            stream_id,
            reason: 0,
        });
    state.process_display_ctrl_commands();
    let _ = state.tick_streaming();
    assert!(
        delivered.lock().unwrap().is_empty(),
        "chain_broken 置位后断链 P 帧绝不得继续转发给外部解码代理"
    );
    assert!(
        extract_window_idr_reqs(&transport).is_empty(),
        "IdrController InFlight 期间重复 WindowRequestIdr 必须去抖不重发"
    );

    // 5) 新 IDR 到达后恢复参考链，IDR 与后续 P 帧正常交付。
    push_window_frame(&transport, 4, 3, FrameKind::Idr);
    push_window_frame(&transport, 5, 4, FrameKind::P);
    let _ = state.tick_streaming();
    assert_eq!(
        *delivered.lock().unwrap(),
        vec![(stream_id, 4, true), (stream_id, 5, false)]
    );
}

#[test]
fn bridge_transport_forwards_per_stream_bytes_and_reset_layer_and_tools_only_hw_decode() {
    use crate::session_bridge::adapters::BridgeTransport;

    struct StubStreamTransport {
        resets: Arc<Mutex<Vec<u8>>>,
    }

    impl Transport for StubStreamTransport {
        fn send_datagram(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn send_reliable(&mut self, _data: &[u8]) -> rc_types::Result<()> {
            Ok(())
        }
        fn poll(&mut self, _timeout: Duration) -> rc_types::Result<Vec<NetEvent>> {
            Ok(Vec::new())
        }
        fn stats(&self) -> NetStats {
            NetStats::default()
        }
        fn tx_queued_bytes_for_stream(&self, layer_id: u8) -> usize {
            usize::from(layer_id) * 777
        }
        fn tx_queued_idr_bytes_for_stream(&self, layer_id: u8) -> usize {
            usize::from(layer_id) * 333
        }
        fn reset_layer(&self, layer_id: u8) {
            self.resets.lock().unwrap().push(layer_id);
        }
    }

    let resets = Arc::new(Mutex::new(Vec::new()));
    let bt = BridgeTransport {
        inner: Box::new(StubStreamTransport {
            resets: Arc::clone(&resets),
        }),
        pending_control: Arc::new(Mutex::new(VecDeque::new())),
        disconnect_flag: Arc::new(AtomicBool::new(false)),
        relay_shutdown: None,
        streaming_started: Arc::new(AtomicBool::new(true)),
    };
    assert_eq!(bt.tx_queued_bytes_for_stream(2), 1_554);
    assert_eq!(bt.tx_queued_idr_bytes_for_stream(3), 999);
    bt.reset_layer(7);
    assert_eq!(*resets.lock().unwrap(), vec![7]);

    // PERF-P0-2：tools_only=true 且 prefer_hardware && prefer_hardware_decode 时，
    // 即便尚未构建桌面 ControllerPipeline（is_hardware_decoder == false, real_pipeline_built == false），
    // effective_use_hw_decode 必须为 true，保证单应用窗口模式可协商 HEVC/AV1 硬解。
    let (mut state, _transport, _updates, _window_shared, _watch_only) =
        make_test_session_loop(true, false);
    state.cfg.prefer_hardware = true;
    state.cfg.prefer_hardware_decode = true;
    state.is_hardware_decoder = false;
    state.real_pipeline_built.store(false, Ordering::Release);
    assert!(
        state.effective_use_hw_decode(),
        "tools_only 模式下尚未建桌面管线时应按 prefer_hardware && prefer_hardware_decode 协商硬解"
    );
    // 一旦已建真实桌面管线但硬件解码降级为软件，遵循实际 is_hardware_decoder == false。
    state.real_pipeline_built.store(true, Ordering::Release);
    assert!(!state.effective_use_hw_decode());
}

#[test]
fn controller_watch_only_blocks_outbound_clipboard_pump() {
    use crate::session_bridge::clipboard_gate::ToggleableClipboardBackend;

    struct StaticClipboard {
        count: Arc<std::sync::atomic::AtomicU64>,
        text: Arc<Mutex<String>>,
    }

    impl rc_session::ClipboardBackend for StaticClipboard {
        fn change_count(&mut self) -> rc_types::Result<u64> {
            Ok(self.count.load(Ordering::Acquire))
        }
        fn read_text(&mut self) -> rc_types::Result<Option<String>> {
            Ok(Some(self.text.lock().unwrap().clone()))
        }
        fn write_text(&mut self, text: &str) -> rc_types::Result<()> {
            *self.text.lock().unwrap() = text.to_string();
            self.count.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }
    }

    let (mut state, transport, _updates, _window_shared, watch_only) =
        make_test_session_loop(false, false);
    let cb_count = Arc::new(std::sync::atomic::AtomicU64::new(1));
    let cb_text = Arc::new(Mutex::new("init".to_string()));
    state.clipboard_enabled_flag.store(true, Ordering::Release);
    state.client.set_controller_meta(Some(ControllerMeta {
        device_id: "ctrl-win".to_string(),
        device_name: "MacBook".to_string(),
        os: "macos".to_string(),
        mode: CONTROLLER_MODE_REMOTE_CONTROL,
    }));
    state
        .client
        .enable_clipboard(Box::new(ToggleableClipboardBackend::new(
            Box::new(StaticClipboard {
                count: Arc::clone(&cb_count),
                text: Arc::clone(&cb_text),
            }),
            Arc::clone(&state.clipboard_enabled_flag),
            Arc::clone(&watch_only),
        )));

    let extract_outbound_cb = |t: &RecordingTransport| -> Vec<String> {
        t.sent_reliable
            .lock()
            .unwrap()
            .iter()
            .filter_map(|raw| match ControlMessage::decode(raw) {
                Ok(ControlMessage::ClipboardNotify { text }) => Some(text),
                _ => None,
            })
            .collect()
    };

    // 1) 非 watch_only 态先预锚基线并确认正常剪贴板同步通路工作。
    let _ = state.tick_streaming();
    *state.clock_anchor.lock().unwrap() -= Duration::from_secs(1);
    *cb_text.lock().unwrap() = "baseline-before-watch".to_string();
    cb_count.store(2, Ordering::Release);
    let _ = state.tick_streaming();
    assert_eq!(
        extract_outbound_cb(&transport),
        vec!["baseline-before-watch".to_string()],
        "进入 watch_only 前应先验证剪贴板已预锚且正常同步"
    );

    // 2) 切入 watch_only：多拍推进 cb_count 与时钟，严禁外发 ClipboardNotify。
    watch_only.store(true, Ordering::Release);
    state.sync_controller_meta();
    transport.sent_reliable.lock().unwrap().clear();
    for step in 1u64..=3 {
        *state.clock_anchor.lock().unwrap() -= Duration::from_secs(1);
        *cb_text.lock().unwrap() = format!("watch-only-secret-{step}");
        cb_count.store(2 + step, Ordering::Release);
        let _ = state.tick_streaming();
        // 直接调用 client.pump_clipboard 也必须被会话层权威阻断。
        state
            .client
            .pump_clipboard(10_000_000 + step * 1_000_000)
            .unwrap();
    }
    assert!(
        extract_outbound_cb(&transport).is_empty(),
        "控制端 watch_only 态严禁经 tick_streaming / client.tick / pump_clipboard 外发剪贴板"
    );

    // 3) watch_only 态入站 ClipboardNotify 同样必须被会话层权威阻断：不覆盖本机剪贴板且累加 received_while_disabled。
    let mut incoming_cb = Vec::new();
    ControlMessage::clipboard_notify("host-push-during-watch".to_string())
        .unwrap()
        .encode(&mut incoming_cb);
    transport
        .events
        .lock()
        .unwrap()
        .push_back(NetEvent::Reliable(incoming_cb));
    *state.clock_anchor.lock().unwrap() -= Duration::from_secs(1);
    let _ = state.tick_streaming();
    assert_eq!(
        *cb_text.lock().unwrap(),
        "watch-only-secret-3",
        "watch_only 态入站 ClipboardNotify 严禁写入本机剪贴板"
    );
    assert_eq!(state.client.clipboard_stats().received_while_disabled, 1);

    // 4) 切回全控态（watch_only -> full control）：重置基线，首拍不得泄露 watch_only 期间复制的内容。
    transport.sent_reliable.lock().unwrap().clear();
    watch_only.store(false, Ordering::Release);
    state.sync_controller_meta();
    *state.clock_anchor.lock().unwrap() -= Duration::from_secs(1);
    let _ = state.tick_streaming();
    assert!(
        extract_outbound_cb(&transport).is_empty(),
        "从 watch_only 切回全控态时必须重置基线，不得泄露观看期复制的敏感内容"
    );

    // 5) 切回全控态之后的新复制内容恢复正常外发。
    *state.clock_anchor.lock().unwrap() -= Duration::from_secs(1);
    *cb_text.lock().unwrap() = "allowed-after-watch".to_string();
    cb_count.store(99, Ordering::Release);
    let _ = state.tick_streaming();
    assert_eq!(
        extract_outbound_cb(&transport),
        vec!["allowed-after-watch".to_string()],
        "切回全控态后新复制内容应正常同步"
    );
}

#[test]
fn session_window_drop_pending_in_overflow_cancels_and_clears_queue() {
    let (mut state, _transport, _updates, _window_shared, _watch_only) =
        make_test_session_loop(false, false);
    state.handle_host_window_capabilities(WindowModeCapabilities {
        supports_window_mode: true,
        max_window_streams: 8,
        supports_unicode_text_input: true,
        supports_app_audio: true,
        supports_window_notifications: true,
        supports_window_file_drop: true,
        supports_window_virtual_display: Some(true),
    });
    for _ in 0..crate::window_drop::MAX_WINDOW_DROP_PENDING_IN {
        state
            .window_mode
            .pending_window_drop_in
            .push_back(vec![0x11]);
    }
    state
        .window_mode
        .pending_window_drop_tx
        .push_back(vec![0x12]);
    state.handle_incoming_window_drop_frame(vec![0x11]);
    assert!(
        state.window_mode.pending_window_drop_in.is_empty(),
        "控制端 pending_window_drop_in 溢出（>=64）时必须立即清空防 OOM"
    );
    assert!(state.window_mode.pending_window_drop_tx.is_empty());
}

/// M2 控制端纵深防御回归：收到被控端 `Capabilities` 且 `supports_window_mode == false` 时，
/// 立即调用 `client.clear_window_streams()` 拆除残留窗口流，防止被控端锁屏/退场后残留孤儿流。
#[test]
fn m2_host_capabilities_disable_window_mode_clears_client_window_streams() {
    let (mut state, _transport, _updates, _window_shared, _watch_only) =
        make_test_session_loop(false, false);
    state.handle_host_window_capabilities(WindowModeCapabilities {
        supports_window_mode: true,
        max_window_streams: 8,
        supports_unicode_text_input: true,
        supports_app_audio: true,
        supports_window_notifications: true,
        supports_window_file_drop: true,
        supports_window_virtual_display: Some(true),
    });
    let make_item = |window_id: u32, stream_id: u8| WindowTopologyItem {
        window_id,
        stream_id,
        app_id: "com.example.app".to_string(),
        parent_window_id: None,
        kind: WindowKind::Main,
        state: WindowTopologyState::Normal,
        rel_x: 0,
        rel_y: 0,
        rel_w: 800,
        rel_h: 600,
        scale_factor: 100,
        title: format!("Win-{window_id}"),
        z_order: 0,
        resizable: true,
        is_overlay_preview: false,
        live_icon_hash: None,
        content_inset: None,
    };
    assert!(
        state.handle_incoming_window_display_ctrl(&DisplayControlMsg::WindowTopologyUpdate {
            revision: 1,
            windows: vec![make_item(101, 1), make_item(102, 2)],
        })
    );
    assert_eq!(state.client.registered_window_stream_ids(), vec![1, 2]);

    state.handle_host_window_capabilities(WindowModeCapabilities::default());
    assert!(
        state.client.registered_window_stream_ids().is_empty(),
        "M2：收到 supports_window_mode=false 的 Capabilities 必须清空已注册窗口流"
    );
}

#[test]
fn paused_window_mode_syncs_codec_pref_on_active_windows_and_reopen_after_close() {
    use crate::codec_selector::CodecSelectionPref;
    use crate::display_ctrl::WindowDisplaySchemeMode;
    use crate::session_bridge::SessionCommand;

    let (mut state, _transport, _updates, _window_shared, watch_only) =
        make_test_session_loop(true, false);
    state.client.set_media_paused(true);
    state.pending_display_tx.clear();
    if let Some(pause_payload) =
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused { paused: true })
    {
        state.pending_display_tx.push_back(pause_payload);
    }

    // 1) 首次在暂停态发 WindowOpenAppReq：严格满足 SetMediaPaused(true) < ClientMediaCaps < WindowOpenAppReq。
    state
        .display_ctrl_rx
        .push_drop_oldest(DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.a".to_string(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
        });
    state.process_display_ctrl_commands();
    let msgs1: Vec<DisplayControlMsg> = state
        .pending_display_tx
        .drain(..)
        .filter_map(|raw| display_ctrl::decode_display_ctrl(&raw))
        .collect();
    let pause_idx = msgs1
        .iter()
        .position(|m| matches!(m, DisplayControlMsg::SetMediaPaused { paused: true }))
        .expect("must keep SetMediaPaused(true) first");
    let caps_idx = msgs1
        .iter()
        .position(|m| matches!(m, DisplayControlMsg::ClientMediaCaps { .. }))
        .expect("first WindowOpenAppReq must emit ClientMediaCaps");
    let open_idx = msgs1
        .iter()
        .position(|m| matches!(m, DisplayControlMsg::WindowOpenAppReq { .. }))
        .expect("must emit WindowOpenAppReq");
    assert!(pause_idx < caps_idx && caps_idx < open_idx);
    assert!(state.window_mode.sent_paused_window_caps);
    assert!(!state.pending_codec_pref_sync);

    // 1.5) P1-2：WindowOpenAppReq 在途期间（窗口流尚未注册）修改 SetCodecPref，
    //      待 WindowOpenAppResp 注册窗口流后立即冲刷最新 ClientMediaCaps。
    state.cmd_rx.push_drop_oldest(SessionCommand::SetCodecPref {
        pref: CodecSelectionPref::OfficeClear,
    });
    state.process_ui_commands();
    assert!(state.pending_display_tx.is_empty());
    assert!(state.pending_codec_pref_sync);

    let win_a = WindowTopologyItem {
        window_id: 201,
        stream_id: 1,
        app_id: "com.example.a".to_string(),
        parent_window_id: None,
        kind: WindowKind::Main,
        state: WindowTopologyState::Normal,
        rel_x: 0,
        rel_y: 0,
        rel_w: 800,
        rel_h: 600,
        scale_factor: 200,
        title: "App A".to_string(),
        z_order: 0,
        resizable: true,
        is_overlay_preview: false,
        live_icon_hash: None,
        content_inset: None,
    };
    assert!(
        state.handle_incoming_window_display_ctrl(&DisplayControlMsg::WindowOpenAppResp {
            app_id: "com.example.a".to_string(),
            ok: true,
            error: None,
            windows: vec![win_a],
        })
    );
    let inflight_flush: Vec<DisplayControlMsg> = state
        .pending_display_tx
        .drain(..)
        .filter_map(|raw| display_ctrl::decode_display_ctrl(&raw))
        .collect();
    assert!(
        inflight_flush.iter().any(|m| matches!(
            m,
            DisplayControlMsg::ClientMediaCaps {
                pref: CodecSelectionPref::OfficeClear,
                ..
            }
        )),
        "WindowOpenAppResp registering stream must flush in-flight pending_codec_pref_sync: {inflight_flush:?}"
    );
    assert!(!state.pending_codec_pref_sync);

    // 1.6) 重复打开第二个应用（偏好未变更）不重复发送冗余 ClientMediaCaps。
    state
        .display_ctrl_rx
        .push_drop_oldest(DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.a2".to_string(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
        });
    state.process_display_ctrl_commands();
    let msgs_dup: Vec<DisplayControlMsg> = state
        .pending_display_tx
        .drain(..)
        .filter_map(|raw| display_ctrl::decode_display_ctrl(&raw))
        .collect();
    assert!(
        msgs_dup
            .iter()
            .all(|m| !matches!(m, DisplayControlMsg::ClientMediaCaps { .. })),
        "second WindowOpenAppReq without pref change must not resend ClientMediaCaps: {msgs_dup:?}"
    );

    // 2) 有活跃窗口流时修改 SetCodecPref：立即下发 ClientMediaCaps，清零 pending_codec_pref_sync。
    state.cmd_rx.push_drop_oldest(SessionCommand::SetCodecPref {
        pref: CodecSelectionPref::Auto,
    });
    state.process_ui_commands();
    let msgs2: Vec<DisplayControlMsg> = state
        .pending_display_tx
        .drain(..)
        .filter_map(|raw| display_ctrl::decode_display_ctrl(&raw))
        .collect();
    assert!(
        msgs2.iter().any(|m| matches!(
            m,
            DisplayControlMsg::ClientMediaCaps {
                pref: CodecSelectionPref::Auto,
                ..
            }
        )),
        "active window stream must immediately sync ClientMediaCaps on SetCodecPref: {msgs2:?}"
    );
    assert!(!state.pending_codec_pref_sync);

    // 2.5) P1-3：暂停态有活跃窗口流，在重连期间改偏好后 Resumed 恢复必须立即补发 ClientMediaCaps。
    state.pending_codec_pref_sync = true;
    state.desired_codec_pref = CodecSelectionPref::OfficeClear;
    state.handle_reconnect_restored(rc_session::ReconnectOutcome::Resumed);
    let resumed_msgs: Vec<DisplayControlMsg> = state
        .pending_display_tx
        .drain(..)
        .filter_map(|raw| display_ctrl::decode_display_ctrl(&raw))
        .collect();
    let resumed_pause = resumed_msgs
        .iter()
        .position(|m| matches!(m, DisplayControlMsg::SetMediaPaused { paused: true }))
        .expect("Resumed paused session must emit SetMediaPaused(true)");
    let resumed_caps = resumed_msgs
        .iter()
        .position(|m| {
            matches!(
                m,
                DisplayControlMsg::ClientMediaCaps {
                    pref: CodecSelectionPref::OfficeClear,
                    ..
                }
            )
        })
        .expect(
            "Resumed paused session with active window streams must flush pending_codec_pref_sync",
        );
    assert!(resumed_pause < resumed_caps);
    assert!(!state.pending_codec_pref_sync);

    // 3) 关闭全部窗口后再修改 SetCodecPref：不立即下发，仅置 pending_codec_pref_sync=true；
    //    随后再打开新应用时必须在 WindowOpenAppReq 之前补发最新 ClientMediaCaps 并清零标志。
    state.client.clear_window_streams();
    state.cmd_rx.push_drop_oldest(SessionCommand::SetCodecPref {
        pref: CodecSelectionPref::UltraLowLatency,
    });
    state.process_ui_commands();
    assert!(
        state.pending_display_tx.is_empty(),
        "paused session with zero window streams must defer ClientMediaCaps"
    );
    assert!(state.pending_codec_pref_sync);

    // 3.5) P2-1：watch_only 下二次拦截 WindowOpenAppReq，绝不误发 ClientMediaCaps 或清零 pending_codec_pref_sync。
    watch_only.store(true, Ordering::Release);
    state
        .display_ctrl_rx
        .push_drop_oldest(DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.blocked".to_string(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
        });
    state.process_display_ctrl_commands();
    assert!(state.pending_display_tx.is_empty());
    assert!(state.pending_codec_pref_sync);
    watch_only.store(false, Ordering::Release);

    state
        .display_ctrl_rx
        .push_drop_oldest(DisplayControlMsg::WindowOpenAppReq {
            app_id: "com.example.b".to_string(),
            display_scheme: WindowDisplaySchemeMode::PhysicalScreen,
        });
    state.process_display_ctrl_commands();
    let msgs3: Vec<DisplayControlMsg> = state
        .pending_display_tx
        .drain(..)
        .filter_map(|raw| display_ctrl::decode_display_ctrl(&raw))
        .collect();
    let caps3_idx = msgs3
        .iter()
        .position(|m| {
            matches!(
                m,
                DisplayControlMsg::ClientMediaCaps {
                    pref: CodecSelectionPref::UltraLowLatency,
                    ..
                }
            )
        })
        .expect("reopen after SetCodecPref must emit updated ClientMediaCaps");
    let open3_idx = msgs3
        .iter()
        .position(|m| matches!(m, DisplayControlMsg::WindowOpenAppReq { .. }))
        .expect("must emit WindowOpenAppReq");
    assert!(caps3_idx < open3_idx);
    assert!(!state.pending_codec_pref_sync);
}

/// Issue #42 回归：控制端 `tick_streaming()` 每拍仅通过 `ClientSession::post_poll_tick`
/// 调用 1 次 `change_count()`（不再在 `tick.rs` 顶部冗余双调），且透传
/// `set_clipboard_min_poll_interval_us(50_000)` 生效。
#[test]
fn controller_tick_streaming_polls_clipboard_change_count_once_per_tick() {
    use crate::session_bridge::clipboard_gate::ToggleableClipboardBackend;

    struct CountingBackend {
        calls: Arc<std::sync::atomic::AtomicU64>,
        count: Arc<std::sync::atomic::AtomicU64>,
        text: Arc<Mutex<String>>,
    }

    impl rc_session::ClipboardBackend for CountingBackend {
        fn change_count(&mut self) -> rc_types::Result<u64> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            Ok(self.count.load(Ordering::Acquire))
        }
        fn read_text(&mut self) -> rc_types::Result<Option<String>> {
            Ok(Some(self.text.lock().unwrap().clone()))
        }
        fn write_text(&mut self, text: &str) -> rc_types::Result<()> {
            *self.text.lock().unwrap() = text.to_string();
            self.count.fetch_add(1, Ordering::AcqRel);
            Ok(())
        }
    }

    let (mut state, transport, _updates, _window_shared, watch_only) =
        make_test_session_loop(false, false);
    let calls = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let count = Arc::new(std::sync::atomic::AtomicU64::new(1));
    let text = Arc::new(Mutex::new("init".to_string()));
    state.clipboard_enabled_flag.store(true, Ordering::Release);
    state
        .client
        .enable_clipboard(Box::new(ToggleableClipboardBackend::new(
            Box::new(CountingBackend {
                calls: Arc::clone(&calls),
                count: Arc::clone(&count),
                text: Arc::clone(&text),
            }),
            Arc::clone(&state.clipboard_enabled_flag),
            Arc::clone(&watch_only),
        )));

    // 1) 默认 min_poll_interval_us == 0：每拍恰好调用 1 次 change_count()（绝非 2 次）。
    for tick_idx in 1u64..=5 {
        *state.clock_anchor.lock().unwrap() -= Duration::from_millis(16);
        let _ = state.tick_streaming();
        assert_eq!(
            calls.load(Ordering::Acquire),
            tick_idx,
            "第 {tick_idx} 拍 tick_streaming 应仅调用 1 次 change_count()"
        );
    }

    // 2) 开启 50ms 最小轮询间隔后，16ms 步进连跑 10 拍（约 160ms）调用次数显著受控，
    //    且本地复制依然正常外发 ClipboardNotify。
    state.client.set_clipboard_min_poll_interval_us(50_000);
    let calls_before = calls.load(Ordering::Acquire);
    transport.sent_reliable.lock().unwrap().clear();
    *text.lock().unwrap() = "copied-during-throttled-ticks".to_string();
    count.store(2, Ordering::Release);
    for _ in 0..10 {
        *state.clock_anchor.lock().unwrap() -= Duration::from_millis(16);
        let _ = state.tick_streaming();
    }
    let delta_calls = calls.load(Ordering::Acquire) - calls_before;
    assert!(
        delta_calls <= 4,
        "50ms 节流下 10 拍（160ms）最多放行 4 次 change_count()，实测 {delta_calls}"
    );
    let outbound: Vec<String> = transport
        .sent_reliable
        .lock()
        .unwrap()
        .iter()
        .filter_map(|raw| match ControlMessage::decode(raw) {
            Ok(ControlMessage::ClipboardNotify { text }) => Some(text),
            _ => None,
        })
        .collect();
    assert_eq!(outbound, vec!["copied-during-throttled-ticks".to_string()]);
}
