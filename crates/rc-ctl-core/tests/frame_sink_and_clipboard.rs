//! `HeadlessFrameSink`（静帧合成/裁剪缩放/PNG 编码/wait 稳定与变化）与 `AgentClipboardSlot` 隔离单测。

use std::time::Duration;

use rc_capture::FrameTexture;
use rc_ctl_core::clipboard::AgentClipboardSlot;
use rc_ctl_core::frame_sink::{HeadlessFrameSink, MAX_PNG_BYTES};
use rc_ctl_core::hooks::StubPlatformHooks;
use rc_ctl_core::observation::PixelRect;
use rc_decode::DecodedFrame;
use rc_render::{Renderer, StillTilePatch};
use rc_session::clipboard::ClipboardBackend;
use rc_types::{CpuFrame, PixelFormat, Rect, Timestamp};

fn solid_cpu_frame(width: u32, height: u32, bgra: [u8; 4]) -> DecodedFrame {
    let mut data = Vec::with_capacity((width * height * 4) as usize);
    for _ in 0..(width * height) {
        data.extend_from_slice(&bgra);
    }
    DecodedFrame {
        texture: FrameTexture::Cpu(CpuFrame {
            width,
            height,
            stride: width * 4,
            format: PixelFormat::Bgra8,
            data,
        }),
        decode_done_ts: Timestamp(1000),
        width,
        height,
    }
}

#[test]
fn headless_sink_composites_still_tiles_crops_scales_and_wait_stable_works_on_zero_fps_static() {
    let sink = HeadlessFrameSink::new();
    let mut rend = sink.as_renderer();
    let hooks = StubPlatformHooks;

    // 1) Present a 640x360 dark-blue frame.
    rend.present(solid_cpu_frame(640, 360, [200, 10, 10, 255]))
        .expect("present");
    assert!(sink.has_frame());

    // 2) Overlay a bright-green StillTilePatch in the top-left 64x64 corner.
    let mut patch_pixels = Vec::with_capacity(64 * 64 * 4);
    for _ in 0..(64 * 64) {
        patch_pixels.extend_from_slice(&[0, 250, 0, 255]);
    }
    rend.apply_still_tile(&StillTilePatch {
        stream_epoch: 1,
        base_frame_seq: 1,
        rect: Rect {
            x: 0,
            y: 0,
            width: 64,
            height: 64,
        },
        format: PixelFormat::Bgra8,
        pixels: patch_pixels,
    })
    .expect("apply tile");

    let cap = sink
        .capture_png(
            &hooks,
            Some(PixelRect {
                x: 0,
                y: 0,
                width: 320,
                height: 180,
            }),
            160,
            None,
            Duration::from_millis(500),
        )
        .expect("capture png");
    assert_eq!(cap.source_size, [640, 360]);
    assert_eq!(cap.image_size, [160, 90]);
    assert!(cap.png_bytes.starts_with(&[0x89, b'P', b'N', b'G']));
    assert!(cap.png_bytes.len() <= MAX_PNG_BYTES);

    // 3) Static screen (0 new frames arriving, Iron Law 2): wait_until_stable succeeds quickly!
    let (_stable_cap, matched) = sink
        .wait_until_stable(
            &hooks,
            None,
            320,
            Duration::from_millis(80),
            Duration::from_millis(500),
        )
        .expect("wait stable");
    assert!(
        matched,
        "zero-fps static screen must satisfy wait_until_stable"
    );

    // 4) Resolution change automatically advances geometry_epoch.
    let ep_before = sink.snapshot_meta().1;
    rend.present(solid_cpu_frame(800, 600, [10, 200, 10, 255]))
        .expect("present resize");
    assert!(sink.snapshot_meta().1 > ep_before);
}

#[test]
fn memory_agent_clipboard_isolates_and_supports_live_pull_and_cached_fallback() {
    let slot = AgentClipboardSlot::new();
    let mut backend = slot.backend();

    // Outbound write bumps change_count for ClipboardChannel without touching OS.
    let c0 = backend.change_count().unwrap();
    slot.set_outbound("hello-remote".to_string()).unwrap();
    assert!(backend.change_count().unwrap() > c0);
    assert_eq!(
        backend.read_text().unwrap().as_deref(),
        Some("hello-remote")
    );

    // Remote push updates last_remote_text.
    backend.write_text("from-host").unwrap();
    assert_eq!(slot.latest_remote_text().as_deref(), Some("from-host"));

    // Timeout on old host cleanly falls back to cached_push.
    let req1 = slot.allocate_pull_req_id();
    let fallback = slot.wait_pull_or_cached(req1, Duration::from_millis(20));
    assert_eq!(fallback.source, "cached_push");
    assert_eq!(fallback.text.as_deref(), Some("from-host"));
    assert!(fallback.available);

    // Live pull responses for concurrent req_ids do not clobber each other.
    let req2 = slot.allocate_pull_req_id();
    let req3 = slot.allocate_pull_req_id();
    slot.on_pull_response(req2, true, Some("resp-for-2".to_string()));
    slot.on_pull_response(req3, true, Some("resp-for-3".to_string()));
    let live2 = slot.wait_pull_or_cached(req2, Duration::from_millis(100));
    let live3 = slot.wait_pull_or_cached(req3, Duration::from_millis(100));
    assert_eq!(live2.source, "live_pull");
    assert_eq!(live2.text.as_deref(), Some("resp-for-2"));
    assert_eq!(live3.source, "live_pull");
    assert_eq!(live3.text.as_deref(), Some("resp-for-3"));
}

#[test]
fn bgra_image_guards_zero_size_and_overflow_without_panicking() {
    let empty = rc_ctl_core::frame_sink::BgraImage {
        width: 0,
        height: 0,
        data: vec![],
    };
    let resized = empty.resize_bilinear(100, 100);
    assert_eq!(resized.width, 0);
    assert!(empty.encode_png_bounded(1024).is_err());

    let small = rc_ctl_core::frame_sink::BgraImage {
        width: 16,
        height: 16,
        data: vec![128; 16 * 16 * 4],
    };
    assert!(small
        .crop(PixelRect {
            x: u32::MAX,
            y: 0,
            width: 4,
            height: 4,
        })
        .is_err());
}
