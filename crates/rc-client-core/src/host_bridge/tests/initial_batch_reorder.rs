use super::mock::{
    build_deferred_hidpi_channel_host, flush_and_drain_display_ctrl, TestHostMediaOverride,
    TestSessionLoopDeps,
};
use super::*;
use crate::codec_selector::CodecSelectionPref;
use rc_session::{TOOL_CHANNEL_AUDIO_CTRL, TOOL_CHANNEL_DISPLAY_CTRL, TOOL_CHANNEL_FILE};

fn push_tool_frame(in_tx: &mpsc::Sender<NetEvent>, channel: u8, payload: Vec<u8>) {
    let mut buf = Vec::new();
    rc_session::proto::ControlMessage::tool_channel(channel, payload)
        .expect("tool_channel")
        .encode(&mut buf);
    in_tx.send(NetEvent::Reliable(buf)).expect("send ToolData");
}

fn make_caps_payload(initial_mouse_mode: Option<&str>) -> Vec<u8> {
    display_ctrl::encode_display_ctrl(&DisplayControlMsg::ClientMediaCaps {
        decode_caps: rc_pipeline::default_codec_capabilities(true),
        refinement_caps: None,
        pref: CodecSelectionPref::Auto,
        supports_ext_codec_flags: true,
        supports_window_mode: false,
        max_window_streams: 0,
        supports_unicode_text_input: false,
        supports_app_audio: false,
        supports_window_notifications: false,
        supports_window_file_drop: false,
        codec_choice_v1: Default::default(),
        supports_clock_wrap: false,
        initial_mouse_mode: initial_mouse_mode.map(str::to_string),
    })
    .expect("encode ClientMediaCaps")
}

type CursorBuildLog = Arc<Mutex<Vec<(bool, rc_encode::Codec)>>>;

fn make_deferred_cursor_host(
    clock: SessionClock,
) -> (
    HostSession,
    mpsc::Sender<NetEvent>,
    mpsc::Receiver<Vec<u8>>,
    CursorBuildLog,
) {
    let built_log = Arc::new(Mutex::new(Vec::<(u32, u32, rc_encode::Codec)>::new()));
    let (mut host, in_tx, out_rx) =
        build_deferred_hidpi_channel_host(clock, 1920, 1080, 60, 60, Arc::clone(&built_log));
    let builds: Arc<Mutex<Vec<(bool, rc_encode::Codec)>>> = Arc::new(Mutex::new(Vec::new()));
    let builds_cb = Arc::clone(&builds);
    host.set_pipeline_factory_for(Box::new(move |pcfg| {
        builds_cb
            .lock()
            .unwrap()
            .push((pcfg.shows_cursor, pcfg.codec));
        let (p, _) = fake_stack_anchored(pcfg, None)?;
        Ok(p)
    }));
    (host, in_tx, out_rx, builds)
}

fn make_override() -> TestHostMediaOverride {
    TestHostMediaOverride {
        native_res: Resolution::new(1920, 1080),
        max_res: Resolution::new(1920, 1080),
        auto_hidpi: false,
        hevc_available: true,
        encode_caps: rc_pipeline::default_codec_capabilities(true),
        platform: None,
    }
}

#[test]
fn initial_batch_hoists_set_mouse_mode_ahead_of_client_media_caps_and_set_codec() {
    // 1) 同拍 [ClientMediaCaps(initial_mouse_mode: None), SetMouseMode("remote")] -> 仅 1 次建流且带 shows_cursor=true
    {
        let clock: SessionClock = Arc::new(|| 10_000);
        let (mut host, in_tx, out_rx, builds) = make_deferred_cursor_host(Arc::clone(&clock));
        let mut deps = TestSessionLoopDeps::new(Arc::clone(&clock));
        let mut ctx = deps.make_ctx(&mut host, make_override());
        let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

        push_tool_frame(&in_tx, TOOL_CHANNEL_DISPLAY_CTRL, make_caps_payload(None));
        push_tool_frame(
            &in_tx,
            TOOL_CHANNEL_DISPLAY_CTRL,
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMouseMode {
                mode: "remote".to_string(),
            })
            .unwrap(),
        );
        ctx.host.tick(Duration::ZERO).expect("tick");
        assert!(ctx.dispatch_incoming_tools());
        let msgs = flush_and_drain_display_ctrl(&mut ctx, &out_rx);
        let log = builds.lock().unwrap();
        assert_eq!(
            log.len(),
            1,
            "same-batch ClientMediaCaps + SetMouseMode must build pipeline exactly once: {log:?}"
        );
        assert!(log[0].0, "initial pipeline must carry shows_cursor=true");
        assert!(
            msgs.iter().any(|m| matches!(
                m,
                DisplayControlMsg::MouseModeState { mode } if mode == "remote"
            )),
            "must emit MouseModeState(remote): {msgs:?}"
        );
    }

    // 2) 同拍 [SetCodec("hevc"), SetMouseMode("remote")] -> 仅 1 次建流且 shows_cursor=true
    {
        let clock: SessionClock = Arc::new(|| 10_000);
        let (mut host, in_tx, out_rx, builds) = make_deferred_cursor_host(Arc::clone(&clock));
        let mut deps = TestSessionLoopDeps::new(Arc::clone(&clock));
        let mut ctx = deps.make_ctx(&mut host, make_override());
        let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

        push_tool_frame(
            &in_tx,
            TOOL_CHANNEL_DISPLAY_CTRL,
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetCodec {
                codec: "hevc".to_string(),
            })
            .unwrap(),
        );
        push_tool_frame(
            &in_tx,
            TOOL_CHANNEL_DISPLAY_CTRL,
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMouseMode {
                mode: "remote".to_string(),
            })
            .unwrap(),
        );
        ctx.host.tick(Duration::ZERO).expect("tick");
        assert!(ctx.dispatch_incoming_tools());
        let log = builds.lock().unwrap();
        assert_eq!(
            log.len(),
            1,
            "SetCodec + SetMouseMode must build once: {log:?}"
        );
        assert!(log[0].0);
    }

    // 3) 同拍 [ClientMediaCaps(Some("remote")), SetMouseMode("local")] -> 显式 local 胜出且仅 1 次建流
    {
        let clock: SessionClock = Arc::new(|| 10_000);
        let (mut host, in_tx, out_rx, builds) = make_deferred_cursor_host(Arc::clone(&clock));
        let mut deps = TestSessionLoopDeps::new(Arc::clone(&clock));
        let mut ctx = deps.make_ctx(&mut host, make_override());
        let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

        push_tool_frame(
            &in_tx,
            TOOL_CHANNEL_DISPLAY_CTRL,
            make_caps_payload(Some("remote")),
        );
        push_tool_frame(
            &in_tx,
            TOOL_CHANNEL_DISPLAY_CTRL,
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMouseMode {
                mode: "local".to_string(),
            })
            .unwrap(),
        );
        ctx.host.tick(Duration::ZERO).expect("tick");
        assert!(ctx.dispatch_incoming_tools());
        let log = builds.lock().unwrap();
        assert_eq!(
            log.len(),
            1,
            "explicit SetMouseMode(local) must build once: {log:?}"
        );
        assert!(!log[0].0, "final shows_cursor must be false for local mode");
        assert_eq!(ctx.mouse_mode.as_str(), "local");
    }
}

#[test]
fn initial_batch_hoists_mouse_mode_before_pause_true_and_respects_resume_barrier_and_other_channels(
) {
    // 1) 同拍 [ClientMediaCaps, SetMediaPaused(true), SetMouseMode("remote")]：
    //    先执行 SetMouseMode("remote")，再执行 SetMediaPaused(true)，0 次建流且 shows_cursor=true, media_paused=true。
    {
        let clock: SessionClock = Arc::new(|| 10_000);
        let (mut host, in_tx, out_rx, builds) = make_deferred_cursor_host(Arc::clone(&clock));
        let mut deps = TestSessionLoopDeps::new(Arc::clone(&clock));
        let mut ctx = deps.make_ctx(&mut host, make_override());
        let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

        push_tool_frame(&in_tx, TOOL_CHANNEL_DISPLAY_CTRL, make_caps_payload(None));
        push_tool_frame(
            &in_tx,
            TOOL_CHANNEL_DISPLAY_CTRL,
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused { paused: true })
                .unwrap(),
        );
        push_tool_frame(
            &in_tx,
            TOOL_CHANNEL_DISPLAY_CTRL,
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMouseMode {
                mode: "remote".to_string(),
            })
            .unwrap(),
        );
        ctx.host.tick(Duration::ZERO).expect("tick");
        assert!(ctx.dispatch_incoming_tools());
        assert_eq!(
            builds.lock().unwrap().len(),
            0,
            "hoisting SetMediaPaused(true) ahead of ClientMediaCaps must build 0 pipelines"
        );
        assert!(ctx.host.is_media_paused());
        assert!(ctx.shows_cursor);
        assert_eq!(ctx.mouse_mode.as_str(), "remote");
    }

    // 2) 同拍 [ClientMediaCaps, {"kind":"set_media_paused"} (缺省 paused=false 栅栏), SetMediaPaused(true)]
    //    + 混入 AUDIO_CTRL / FILE 通道帧：缺省恢复帧作栅栏禁止前置其后的 PauseTrue，
    //    因此 ClientMediaCaps 正常建流 1 次随后末尾暂停（若漏判栅栏则会错误前置 PauseTrue 导致 0 次建流），
    //    且非控制通道（AUDIO_CTRL）正常生效、顺序零漂移。
    {
        let clock: SessionClock = Arc::new(|| 10_000);
        let (mut host, in_tx, out_rx, builds) = make_deferred_cursor_host(Arc::clone(&clock));
        let mut deps = TestSessionLoopDeps::new(Arc::clone(&clock));
        let mut ctx = deps.make_ctx(&mut host, make_override());
        let _ = flush_and_drain_display_ctrl(&mut ctx, &out_rx);

        push_tool_frame(
            &in_tx,
            TOOL_CHANNEL_AUDIO_CTRL,
            br#"{"muted":true}"#.to_vec(),
        );
        push_tool_frame(&in_tx, TOOL_CHANNEL_DISPLAY_CTRL, make_caps_payload(None));
        push_tool_frame(
            &in_tx,
            TOOL_CHANNEL_DISPLAY_CTRL,
            br#"{"kind":"set_media_paused"}"#.to_vec(),
        );
        push_tool_frame(&in_tx, TOOL_CHANNEL_FILE, b"dummy".to_vec());
        push_tool_frame(
            &in_tx,
            TOOL_CHANNEL_DISPLAY_CTRL,
            display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused { paused: true })
                .unwrap(),
        );
        ctx.host.tick(Duration::ZERO).expect("tick");
        assert!(ctx.dispatch_incoming_tools());
        assert_eq!(
            builds.lock().unwrap().len(),
            1,
            "omitted paused field defaults to false and must act as barrier preventing PauseTrue hoist"
        );
        assert!(ctx.host.is_media_paused());
        assert!(ctx.audio_muted);
    }
}

#[test]
fn reorder_initial_batch_preserves_non_display_ctrl_indices_and_resume_barrier_ordering() {
    use crate::host_bridge::session_loop::initial_batch_reorder::reorder_initial_display_ctrl_batch;

    let caps = make_caps_payload(None);
    let pause_true =
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused { paused: true })
            .unwrap();
    let pause_false =
        display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMediaPaused { paused: false })
            .unwrap();
    let mouse_remote = display_ctrl::encode_display_ctrl(&DisplayControlMsg::SetMouseMode {
        mode: "remote".to_string(),
    })
    .unwrap();
    let audio_payload = br#"{"muted":true}"#.to_vec();
    let file_payload = b"file-chunk-keep-index".to_vec();

    // 1) 非 DISPLAY_CTRL 通道帧（AUDIO_CTRL@0、FILE@3）在重排后绝对索引与字节内容零漂移，
    //    同时 SetMouseMode("remote") 被前置到 ClientMediaCaps 之前。
    let mut batch1 = vec![
        (TOOL_CHANNEL_AUDIO_CTRL, audio_payload.clone()),
        (TOOL_CHANNEL_DISPLAY_CTRL, caps.clone()),
        (TOOL_CHANNEL_DISPLAY_CTRL, pause_true.clone()),
        (TOOL_CHANNEL_FILE, file_payload.clone()),
        (TOOL_CHANNEL_DISPLAY_CTRL, mouse_remote.clone()),
    ];
    reorder_initial_display_ctrl_batch(&mut batch1);
    assert_eq!(batch1[0], (TOOL_CHANNEL_AUDIO_CTRL, audio_payload.clone()));
    assert_eq!(batch1[1], (TOOL_CHANNEL_DISPLAY_CTRL, mouse_remote.clone()));
    assert_eq!(batch1[2], (TOOL_CHANNEL_DISPLAY_CTRL, pause_true.clone()));
    assert_eq!(batch1[3], (TOOL_CHANNEL_FILE, file_payload.clone()));
    assert_eq!(batch1[4], (TOOL_CHANNEL_DISPLAY_CTRL, caps.clone()));

    // 2) [SetMediaPaused(true), SetMediaPaused(false), ClientMediaCaps]：
    //    PauseTrue 本就位于 first_builder_pos(ResumeBarrier) 之前，且其后无 MouseMode，整批完全不动。
    let mut batch2 = vec![
        (TOOL_CHANNEL_DISPLAY_CTRL, pause_true.clone()),
        (TOOL_CHANNEL_DISPLAY_CTRL, pause_false.clone()),
        (TOOL_CHANNEL_DISPLAY_CTRL, caps.clone()),
    ];
    let expected_batch2 = batch2.clone();
    reorder_initial_display_ctrl_batch(&mut batch2);
    assert_eq!(batch2, expected_batch2);

    // 3) 当 first_builder_pos 本身是 ResumeBarrier：[SetMediaPaused(false), SetMouseMode("remote")]
    //    -> MouseMode 前置到 ResumeBarrier 之前，避免先恢复建流再因切换鼠标模式二次重建。
    let mut batch3 = vec![
        (TOOL_CHANNEL_DISPLAY_CTRL, pause_false.clone()),
        (TOOL_CHANNEL_DISPLAY_CTRL, mouse_remote.clone()),
    ];
    reorder_initial_display_ctrl_batch(&mut batch3);
    assert_eq!(batch3[0], (TOOL_CHANNEL_DISPLAY_CTRL, mouse_remote));
    assert_eq!(batch3[1], (TOOL_CHANNEL_DISPLAY_CTRL, pause_false));
}
