//! `SessionHeadlessOverrides` 管线构造与自定义隔离剪贴板单测。

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use rc_decode::DecodedFrame;
use rc_pipeline::{PipelineConfig, RawVideoFrame};
use rc_proto::split_frame;
use rc_render::Renderer;
use rc_session::testkit::SharedFakeClipboard;
use rc_types::{FrameKind, FrameSeq, Resolution, Result, Timestamp};

use crate::session_bridge::adapters::{
    build_controller_pipeline_with_overrides, create_clipboard_backend, ActiveDecoderInfoShared,
};
use crate::session_bridge::SessionHeadlessOverrides;

struct CountingHeadlessRenderer {
    presented: Arc<AtomicUsize>,
}

impl Renderer for CountingHeadlessRenderer {
    fn present(&mut self, _frame: DecodedFrame) -> Result<Timestamp> {
        self.presented.fetch_add(1, Ordering::AcqRel);
        Ok(Timestamp(12_000))
    }

    fn resize(&mut self, _size: (u32, u32)) -> Result<()> {
        Ok(())
    }

    fn set_vsync(&mut self, _on: bool) {}

    fn set_cursor(&mut self, _pos: (i32, i32), _visible: bool) {}
}

#[test]
fn build_pipeline_with_overrides_wires_headless_renderer_and_raw_video_tap() {
    let presented = Arc::new(AtomicUsize::new(0));
    let presented_clone = Arc::clone(&presented);
    let tapped = Arc::new(AtomicUsize::new(0));
    let tapped_clone = Arc::clone(&tapped);

    let overrides = SessionHeadlessOverrides {
        raw_video_tap: Some(Arc::new(move |_frame: &RawVideoFrame<'_>| {
            tapped_clone.fetch_add(1, Ordering::AcqRel);
        })),
        renderer_factory: Some(Arc::new(move |_cfg: &PipelineConfig| {
            Ok((
                Box::new(CountingHeadlessRenderer {
                    presented: Arc::clone(&presented_clone),
                }) as Box<dyn Renderer>,
                "headless-test".to_string(),
            ))
        })),
        clipboard_factory: None,
        on_clipboard_pull_resp: None,
    };

    let pcfg = PipelineConfig {
        resolution: Resolution::new(320, 180),
        fps: 60,
        prefer_hardware: false,
        async_decode: false,
        ..PipelineConfig::default()
    };
    let info_slot = Arc::new(ActiveDecoderInfoShared::new());
    let bypass = Arc::new(AtomicBool::new(false));
    let mut built = build_controller_pipeline_with_overrides(
        &pcfg,
        false,
        false,
        Instant::now(),
        None,
        &info_slot,
        &bypass,
        Some(&overrides),
    )
    .expect("build headless pipeline");

    assert_eq!(built.backend_label, "fake+headless-test");
    assert_eq!(built.layer_addr, 0);

    let payload = vec![0u8, 0, 0, 1, 0x65, 0x11, 0x22];
    for pkt in split_frame(
        FrameSeq(1),
        FrameKind::Idr,
        Timestamp(10_000),
        Timestamp(10_200),
        0,
        &payload,
        1200,
    ) {
        let _ = built.pipeline.push_datagram(&pkt, 11_000).expect("push");
    }
    assert_eq!(tapped.load(Ordering::Acquire), 1);
    assert_eq!(presented.load(Ordering::Acquire), 1);
}

#[test]
fn create_clipboard_backend_prefers_custom_isolated_factory_even_when_prefer_hardware_false() {
    let slot = SharedFakeClipboard::new();
    slot.simulate_local_copy(Some("isolated-agent-text"));
    let slot_clone = slot.clone();
    let overrides = SessionHeadlessOverrides {
        raw_video_tap: None,
        renderer_factory: None,
        clipboard_factory: Some(Arc::new(move || Some(Box::new(slot_clone.clone())))),
        on_clipboard_pull_resp: None,
    };

    // Without overrides and prefer_hardware=false -> None (never touches OS clipboard).
    assert!(create_clipboard_backend(false, None).is_none());

    // With custom factory -> returns isolated per-session backend.
    let mut cb = create_clipboard_backend(false, Some(&overrides)).expect("custom clipboard");
    assert_eq!(
        cb.read_text().unwrap().as_deref(),
        Some("isolated-agent-text")
    );
    cb.write_text("from-remote").unwrap();
    assert_eq!(slot.writes(), vec!["from-remote".to_string()]);
}
