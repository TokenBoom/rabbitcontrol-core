use super::*;
#[test]
fn capacity_observations_assembly_steps() {
    for fps in [89, 90, 119, 120, 240, 241] {
        let mut c = ControllerPipeline::new(PipelineConfig {
            fps,
            async_decode: false,
            prefer_hardware: false,
            ..PipelineConfig::default()
        })
        .unwrap();
        let push = |c: &mut ControllerPipeline, k: u32| {
            let pkt = split_frame_with_flags(
                FrameSeq(k as u64),
                FrameKind::P,
                HeaderFlags::default().with_codec(rc_encode::Codec::H264),
                Timestamp(k),
                Timestamp(k),
                0,
                &[7; 2100],
                1200,
            );
            let (h, p) = MediaHeader::parse_datagram(&pkt[0]).unwrap();
            let (out, evicted) = c.assembler.push_evicting(&h, p).unwrap();
            assert!(out.is_none());
            (c.assembler.in_flight_frames(), evicted.len(), p.len())
        };
        let before: Vec<_> = (1..=5).map(|k| push(&mut c, k)).collect();
        let new = if fps >= 90 { 89 } else { 90 };
        c.update_stream_fps(new);
        let old = c.assembler.in_flight_frames();
        let after = push(&mut c, 6);
        eprintln!("CAP asm fps={fps} in_flight_evicted_firstPayloadBytes={before:?} changed={new} old={old} next={after:?}");
        let cap = if fps >= 90 { 3 } else { 2 };
        assert_eq!(old, cap);
        for (i, (n, l, _)) in before.into_iter().enumerate() {
            assert_eq!((n, l), ((i + 1).min(cap), usize::from(i >= cap)));
        }
        assert_eq!((after.0, after.1), if fps >= 90 { (2, 2) } else { (3, 0) });
    }
}
