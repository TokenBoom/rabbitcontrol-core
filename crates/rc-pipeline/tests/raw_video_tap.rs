//! `ControllerPipeline::set_raw_video_tap` 旁路回调回归测试（同步与异步解码双模式）。

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rc_decode::{FakeDecoder, FakeDecoderConfig};
use rc_encode::Codec;
use rc_pipeline::{ControllerPipeline, PipelineConfig, RawVideoFrame};
use rc_proto::split_frame;
use rc_render::{FakeRenderer, FakeRendererConfig};
use rc_types::{FrameKind, FrameSeq, Resolution, Timestamp};

type SeenFrames = Vec<(u64, FrameKind, Codec, usize)>;

fn build_pipeline(async_decode: bool) -> ControllerPipeline {
    let res = Resolution::new(320, 180);
    let cfg = PipelineConfig {
        resolution: res,
        fps: 60,
        prefer_hardware: false,
        async_decode,
        ..PipelineConfig::default()
    };
    let dec = FakeDecoder::new(FakeDecoderConfig {
        resolution: res,
        ..FakeDecoderConfig::default()
    })
    .expect("fake decoder");
    let rend = FakeRenderer::new(FakeRendererConfig {
        size: (res.width, res.height),
        ..FakeRendererConfig::default()
    })
    .expect("fake renderer");
    ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(rend))
        .expect("controller pipeline")
}

#[test]
fn raw_video_tap_observes_assembled_frames_without_affecting_decode() {
    let mut pipeline = build_pipeline(false);
    let seen: Arc<Mutex<SeenFrames>> = Arc::new(Mutex::new(Vec::new()));
    let seen_cb = Arc::clone(&seen);
    pipeline.set_raw_video_tap(Some(Arc::new(move |frame: &RawVideoFrame<'_>| {
        seen_cb
            .lock()
            .unwrap()
            .push((frame.seq.0, frame.kind, frame.codec, frame.data.len()));
    })));

    let payload = vec![0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0xAA, 0xBB];
    let pkts = split_frame(
        FrameSeq(1),
        FrameKind::Idr,
        Timestamp(10_000),
        Timestamp(10_500),
        0,
        &payload,
        1200,
    );
    let mut presented = false;
    for pkt in pkts {
        presented |= pipeline.push_datagram(&pkt, 11_000).expect("push");
    }
    assert!(presented, "frame should decode and present normally");

    let recorded = seen.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0], (1, FrameKind::Idr, Codec::H264, payload.len()));
    drop(recorded);

    pipeline.set_raw_video_tap(None);
    let pkts2 = split_frame(
        FrameSeq(2),
        FrameKind::P,
        Timestamp(26_000),
        Timestamp(26_500),
        0,
        &payload,
        1200,
    );
    for pkt in pkts2 {
        let _ = pipeline.push_datagram(&pkt, 27_000).expect("push 2");
    }
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn raw_video_tap_observes_assembled_frames_in_async_decode_mode() {
    let mut pipeline = build_pipeline(true);
    let seen: Arc<Mutex<SeenFrames>> = Arc::new(Mutex::new(Vec::new()));
    let seen_cb = Arc::clone(&seen);
    pipeline.set_raw_video_tap(Some(Arc::new(move |frame: &RawVideoFrame<'_>| {
        seen_cb
            .lock()
            .unwrap()
            .push((frame.seq.0, frame.kind, frame.codec, frame.data.len()));
    })));

    let payload = vec![0x00, 0x00, 0x00, 0x01, 0x65, 0x01, 0x02, 0x03, 0x04];
    for (seq, kind, ts) in [
        (1u64, FrameKind::Idr, 10_000u32),
        (2u64, FrameKind::P, 26_000u32),
    ] {
        let pkts = split_frame(
            FrameSeq(seq),
            kind,
            Timestamp(ts),
            Timestamp(ts + 500),
            0,
            &payload,
            1200,
        );
        for pkt in pkts {
            let _ = pipeline.push_datagram(&pkt, ts + 1_000).expect("push");
        }
    }

    let deadline = Instant::now() + Duration::from_secs(2);
    while pipeline.displayed() < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }

    let recorded = seen.lock().unwrap();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0], (1, FrameKind::Idr, Codec::H264, payload.len()));
    assert_eq!(recorded[1], (2, FrameKind::P, Codec::H264, payload.len()));
}
