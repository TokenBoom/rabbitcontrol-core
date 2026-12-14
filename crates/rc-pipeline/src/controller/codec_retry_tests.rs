use super::*;
use rc_capture::FrameTexture;
use rc_decode::{DecodeOutput, DecodedFrame, Decoder};
use rc_encode::Codec;
use rc_proto::{split_frame_with_flags, HeaderFlags};
use rc_render::{FakeRenderer, FakeRendererConfig};
use rc_types::{CpuFrame, Error, FrameKind, FrameSeq, PixelFormat, Resolution, Timestamp};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

struct FailOnceThenOkDecoder {
    fail_on_call: bool,
    calls: Arc<AtomicUsize>,
    res: Resolution,
}

impl Decoder for FailOnceThenOkDecoder {
    fn decode(
        &mut self,
        _packet: &[u8],
        _kind: FrameKind,
        _deadline: Timestamp,
    ) -> rc_types::Result<DecodeOutput> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        if self.fail_on_call {
            return Err(Error::Decoder("simulated hw decode error".to_string()));
        }
        Ok(DecodeOutput::Frame(DecodedFrame {
            texture: FrameTexture::Cpu(CpuFrame {
                width: self.res.width,
                height: self.res.height,
                format: PixelFormat::Bgra8,
                stride: self.res.width * 4,
                data: vec![0u8; (self.res.width * self.res.height * 4) as usize],
            }),
            decode_done_ts: Timestamp(100),
            width: self.res.width,
            height: self.res.height,
        }))
    }

    fn flush(&mut self) -> rc_types::Result<()> {
        Ok(())
    }

    fn needs_keyframe(&self) -> bool {
        false
    }
}

fn make_single_pkt_datagram(seq: u64, codec: Codec, kind: FrameKind) -> Vec<u8> {
    let mut flags = HeaderFlags::from_kind(kind);
    match codec {
        Codec::H264 => {}
        Codec::Hevc => flags = HeaderFlags(flags.0 | HeaderFlags::HEVC),
        Codec::Av1 => flags = HeaderFlags(flags.0 | HeaderFlags::CODEC_EXT),
    }
    let pkts = split_frame_with_flags(
        FrameSeq(seq),
        kind,
        flags,
        Timestamp(1000 + (seq as u32) * 16_000),
        Timestamp(1500 + (seq as u32) * 16_000),
        seq as u16,
        &[0x00, 0x00, 0x00, 0x01],
        1200,
    );
    pkts.into_iter().next().expect("single packet")
}

#[test]
fn n05_sync_recoverable_decode_error_deactivates_blocks_and_recovers_on_retry_permit() {
    let res = Resolution::new(8, 8);
    let mut cfg = PipelineConfig {
        codec: Codec::Hevc,
        resolution: res,
        fps: 60,
        prefer_hardware: true,
        async_decode: false,
        ..PipelineConfig::default()
    };
    cfg.trace_capacity = 64;

    let calls = Arc::new(AtomicUsize::new(0));
    let dec = FailOnceThenOkDecoder {
        fail_on_call: true,
        calls: Arc::clone(&calls),
        res,
    };
    let rend = FakeRenderer::new(FakeRendererConfig {
        size: (8, 8),
        ..FakeRendererConfig::default()
    })
    .unwrap();
    let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(rend)).unwrap();
    ctrl.set_recoverable_decode_errors(true);

    let swap_calls = Arc::clone(&calls);
    ctrl.set_decoder_swap_factory(Arc::new(move |next_cfg| {
        Ok(Box::new(FailOnceThenOkDecoder {
            fail_on_call: false,
            calls: Arc::clone(&swap_calls),
            res: next_cfg.resolution,
        }))
    }));

    // 1) Frame seq=10 fails with Error::Decoder -> recoverable, NOT fatal!
    let r1 = ctrl.push_datagram(
        &make_single_pkt_datagram(10, Codec::Hevc, FrameKind::Idr),
        10_000,
    );
    assert!(r1.is_ok(), "recoverable mode must not kill pipeline");
    let f1 = ctrl
        .take_decode_failure()
        .expect("must emit attributable CodecDecodeFailure");
    assert_eq!(f1.codec, Codec::Hevc);
    assert_eq!(f1.frame_seq, Some(FrameSeq(10)));
    assert_eq!(f1.conn_epoch, 1);
    assert_eq!(
        f1.restriction_reason,
        crate::CodecRestrictionReason::DecodeFailed
    );
    assert_eq!(calls.load(Ordering::Acquire), 1);

    // 2) Next frame seq=11 (same HEVC) MUST stay Blocked and NOT resurrect broken decoder!
    let r2 = ctrl.push_datagram(
        &make_single_pkt_datagram(11, Codec::Hevc, FrameKind::P),
        26_000,
    );
    assert!(r2.is_ok());
    assert!(
        ctrl.take_decode_failure().is_none(),
        "no duplicate failure spam"
    );
    assert!(
        !ctrl.take_keyframe_request(),
        "no NeedKeyframe storm while blocked"
    );
    assert_eq!(
        calls.load(Ordering::Acquire),
        1,
        "broken decoder must NOT be resurrected on seq=11"
    );

    // 3) Install retry permit for (HEVC, start_seq=15): seq=12 < 15 stays blocked, seq=15 recreates & confirms IDR!
    let early = ctrl.install_codec_retry_permit(Codec::Hevc, 15);
    assert!(!early, "highest_delivered=11 < 15");

    let _ = ctrl.push_datagram(
        &make_single_pkt_datagram(12, Codec::Hevc, FrameKind::P),
        42_000,
    );
    assert_eq!(
        calls.load(Ordering::Acquire),
        1,
        "pre-start_seq frame must not consume retry permit"
    );

    let r3 = ctrl.push_datagram(
        &make_single_pkt_datagram(15, Codec::Hevc, FrameKind::Idr),
        58_000,
    );
    assert!(matches!(r3, Ok(true)), "seq=15 must decode & present");
    let idrs = ctrl.drain_decoded_desktop_idrs();
    assert_eq!(idrs.len(), 1);
    assert_eq!(idrs[0].seq, FrameSeq(15));
    assert_eq!(idrs[0].codec, Codec::Hevc);
    assert_eq!(idrs[0].conn_epoch, 1);

    // 4) Healthy active decoder on HEVC MUST return false (no disruption to healthy stream!).
    let healthy_noop = ctrl.install_codec_retry_permit(Codec::Hevc, 15);
    assert!(
        !healthy_noop,
        "already-healthy decoder on target codec must not be disrupted"
    );

    // 5) Early-arrived check when blocked on different failed codec (AV1): highest_delivered=15 >= 15 -> returns true!
    let early_other = ctrl.install_codec_retry_permit(Codec::Av1, 15);
    assert!(
        early_other,
        "deactivated/different-codec retry with highest_delivered >= start_seq must report early arrival"
    );
}

#[test]
fn n05_async_recoverable_decode_error_keeps_worker_alive_and_recovers_with_permit() {
    let res = Resolution::new(8, 8);
    let cfg = PipelineConfig {
        codec: Codec::Hevc,
        resolution: res,
        fps: 60,
        prefer_hardware: true,
        async_decode: true,
        trace_capacity: 64,
        ..PipelineConfig::default()
    };

    let calls = Arc::new(AtomicUsize::new(0));
    let dec = FailOnceThenOkDecoder {
        fail_on_call: true,
        calls: Arc::clone(&calls),
        res,
    };
    let rend = FakeRenderer::new(FakeRendererConfig {
        size: (8, 8),
        ..FakeRendererConfig::default()
    })
    .unwrap();
    let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(rend)).unwrap();
    ctrl.set_recoverable_decode_errors(true);

    let swap_calls = Arc::clone(&calls);
    ctrl.set_decoder_swap_factory(Arc::new(move |next_cfg| {
        Ok(Box::new(FailOnceThenOkDecoder {
            fail_on_call: false,
            calls: Arc::clone(&swap_calls),
            res: next_cfg.resolution,
        }))
    }));

    // 1) Async worker hits Error::Decoder on seq=20 -> must NOT mark fatal_error, must emit failure!
    ctrl.push_datagram(
        &make_single_pkt_datagram(20, Codec::Hevc, FrameKind::Idr),
        10_000,
    )
    .unwrap();
    let mut got_fail = None;
    for _ in 0..100 {
        let _ = ctrl.tick(20_000).unwrap();
        if let Some(f) = ctrl.take_decode_failure() {
            got_fail = Some(f);
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let fail = got_fail.expect("async recoverable decode failure must be reported");
    assert_eq!(fail.codec, Codec::Hevc);
    assert_eq!(fail.frame_seq, Some(FrameSeq(20)));
    assert!(
        !ctrl.has_fatal_error(),
        "worker must remain alive in recoverable mode"
    );

    // 2) Advance conn_epoch (e.g. after Resumed), install retry permit (HEVC, 25), send IDR seq=25.
    let epoch2 = ctrl.advance_conn_epoch();
    assert_eq!(epoch2, 2);
    assert!(!ctrl.install_codec_retry_permit(Codec::Hevc, 25));
    ctrl.push_datagram(
        &make_single_pkt_datagram(25, Codec::Hevc, FrameKind::Idr),
        40_000,
    )
    .unwrap();

    let mut confirmed = Vec::new();
    for _ in 0..100 {
        let _ = ctrl.tick(50_000).unwrap();
        confirmed = ctrl.drain_decoded_desktop_idrs();
        if !confirmed.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(confirmed.len(), 1);
    assert_eq!(confirmed[0].seq, FrameSeq(25));
    assert_eq!(confirmed[0].codec, Codec::Hevc);
    assert_eq!(confirmed[0].conn_epoch, 2);
    ctrl.shutdown();
}
