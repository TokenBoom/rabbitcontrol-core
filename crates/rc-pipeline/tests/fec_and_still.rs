//! 自适应 XOR FEC 与静止快照透传回归测试（Phase 3 Wave B1）。

use std::sync::Arc;
use std::time::Duration;

use rc_capture::{
    CaptureBackend, CpuFrame, DisplayInfo, FakeBackend, FakeBackendConfig, FakeContent,
    StillSnapshotSource,
};
use rc_decode::{FakeDecoder, FakeDecoderConfig};
use rc_encode::{EncoderConfig, FakeEncoder};
use rc_net::quic::{max_media_payload, max_media_payload_with_fec, DEFAULT_MTU};
use rc_pipeline::host::datagram_header;
use rc_pipeline::{ControllerPipeline, HostPipeline, PipelineConfig};
use rc_render::{FakeRenderer, FakeRendererConfig};
use rc_types::{DisplayId, PixelFormat, Resolution};

fn pipeline_cfg(async_decode: bool) -> PipelineConfig {
    PipelineConfig {
        resolution: Resolution::new(1280, 720),
        fps: 30,
        bitrate_bps: 10_000_000,
        prefer_hardware: false,
        async_decode,
        target_latency_us: 22_000,
        trace_capacity: 256,
        max_packet_payload: max_media_payload(DEFAULT_MTU),
        ..PipelineConfig::default()
    }
}

fn large_fake_encoder(bytes_per_frame: usize) -> Box<dyn rc_encode::Encoder> {
    Box::new(
        FakeEncoder::with_tuning(
            EncoderConfig {
                resolution: Resolution::new(1280, 720),
                fps: 30,
                bitrate_bps: 10_000_000,
                ..EncoderConfig::default()
            },
            100,
            bytes_per_frame,
        )
        .expect("fake encoder"),
    )
}

fn dynamic_capture() -> Box<dyn CaptureBackend> {
    Box::new(
        FakeBackend::new(FakeBackendConfig {
            display: DisplayInfo {
                id: DisplayId(0),
                resolution: Resolution::new(1280, 720),
                scale: 1.0,
                hdr: false,
            },
            fps: 30,
            content: FakeContent::Dynamic,
            dirty_rect: None,
        })
        .expect("fake capture"),
    )
}

fn next_frame_datagrams(host: &mut HostPipeline) -> Vec<Vec<u8>> {
    for i in 0..400u32 {
        if let Some(dgs) = host.tick(i * 1_000).expect("host tick") {
            if !dgs.is_empty() {
                return dgs;
            }
        }
        host.wait_event(Duration::from_millis(5));
    }
    panic!("host pipeline produced no datagrams within 400 rounds");
}

#[test]
fn zero_loss_emits_zero_parity_packets_and_three_percent_loss_recovers_in_controller() {
    let mut host = HostPipeline::with_backends_paced(
        pipeline_cfg(false),
        dynamic_capture(),
        large_fake_encoder(6_000),
        true,
    )
    .expect("host pipeline");
    let mut ctrl = ControllerPipeline::with_backends(
        pipeline_cfg(false),
        Box::new(FakeDecoder::new(FakeDecoderConfig::default()).expect("dec")),
        Box::new(FakeRenderer::new(FakeRendererConfig::default()).expect("ren")),
    )
    .expect("ctrl pipeline");

    // 1) 0% loss -> zero PARITY packets.
    host.set_fec_loss_rate(0.0);
    let clean_dgs = next_frame_datagrams(&mut host);
    assert!(clean_dgs.len() >= 4, "6KB 帧应拆分为 >=4 个数据包");
    assert!(
        clean_dgs
            .iter()
            .all(|d| !datagram_header(d).expect("hdr").flags.is_parity()),
        "0% 丢包下绝不得发出任何 PARITY 冗余包"
    );
    for d in &clean_dgs {
        let _ = ctrl.push_datagram(d, 1_000).expect("push clean");
    }
    assert_eq!(ctrl.displayed(), 1);
    assert!(!ctrl.take_keyframe_request());

    // 2) 3% loss -> emits PARITY packet within FEC MTU headroom, and dropping 1 data packet recovers seamlessly.
    host.set_fec_loss_rate(0.03);
    let fec_dgs = next_frame_datagrams(&mut host);
    let parity_count = fec_dgs
        .iter()
        .filter(|d| datagram_header(d).expect("hdr").flags.is_parity())
        .count();
    assert_eq!(
        parity_count, 1,
        "3% 丢包对 >=4 片帧应精确附加 1 个 XOR 冗余包"
    );
    for d in &fec_dgs {
        let hdr = datagram_header(d).expect("hdr");
        if !hdr.flags.is_parity() {
            assert!(
                usize::from(hdr.payload_len) <= max_media_payload_with_fec(DEFAULT_MTU),
                "开启 FEC 后数据包负载必须严格遵守 max_media_payload_with_fec 预算"
            );
        }
        assert!(
            d.len() <= DEFAULT_MTU - rc_net::quic::QUIC_OVERHEAD,
            "含冗余包在内整包不得超过 MTU - QUIC_OVERHEAD: {}",
            d.len()
        );
    }

    // Drop packet index 1 (middle data packet) and feed all remaining data + parity packets.
    for (idx, d) in fec_dgs.iter().enumerate() {
        if idx == 1 {
            continue;
        }
        let _ = ctrl.push_datagram(d, 35_000).expect("push with 1 loss");
    }
    assert_eq!(
        ctrl.displayed(),
        2,
        "丢失 1 个数据包后 ControllerPipeline 必须经 FEC 恢复并解码上屏"
    );
    assert!(
        !ctrl.take_keyframe_request(),
        "单包丢失被 FEC 救回后不得触发虚假关键帧请求"
    );

    ctrl.shutdown();
    host.shutdown();
    assert_eq!(ctrl.trace().summary().lost_in_network, 0);
}

#[test]
fn host_pipeline_passthrough_for_snapshot_still_frame_and_encoded_frame_count() {
    struct StaticTestSource(CpuFrame);
    impl StillSnapshotSource for StaticTestSource {
        fn snapshot_still_frame(&self) -> Option<CpuFrame> {
            Some(self.0.clone())
        }
    }

    let expected = CpuFrame {
        width: 8,
        height: 8,
        format: PixelFormat::Bgra8,
        stride: 32,
        data: vec![0x7A; 256],
    };
    let cap_static = FakeBackend::new(FakeBackendConfig {
        display: DisplayInfo {
            id: DisplayId(0),
            resolution: Resolution::new(1280, 720),
            scale: 1.0,
            hdr: false,
        },
        fps: 30,
        content: FakeContent::Static,
        dirty_rect: None,
    })
    .expect("static cap")
    .with_still_snapshot_source(Arc::new(StaticTestSource(expected.clone())));

    let mut host_static = HostPipeline::with_backends_paced(
        pipeline_cfg(false),
        Box::new(cap_static),
        large_fake_encoder(256),
        true,
    )
    .expect("host static");
    assert_eq!(host_static.encoded_frame_count(), 0);
    let snap = host_static
        .snapshot_still_frame()
        .expect("静止画面应直接透传 StillSnapshotSource");
    assert_eq!(snap.data, expected.data);
    assert_eq!(host_static.encoded_frame_count(), 0);
    host_static.shutdown();

    let mut host_dyn = HostPipeline::with_backends_paced(
        pipeline_cfg(false),
        dynamic_capture(),
        large_fake_encoder(256),
        true,
    )
    .expect("host dyn");
    assert!(host_dyn.snapshot_still_frame().is_none());
    let _ = next_frame_datagrams(&mut host_dyn);
    assert!(host_dyn.encoded_frame_count() >= 1);
    host_dyn.shutdown();
}

#[test]
fn multiblock_idr_120_packets_recovers_three_distinct_subgroup_losses_in_controller() {
    let mut cfg = pipeline_cfg(false);
    cfg.max_packet_payload = max_media_payload_with_fec(DEFAULT_MTU);
    let mut host = HostPipeline::with_backends_paced(
        cfg.clone(),
        dynamic_capture(),
        large_fake_encoder(130_000),
        true,
    )
    .expect("host pipeline");
    let mut ctrl = ControllerPipeline::with_backends(
        cfg,
        Box::new(FakeDecoder::new(FakeDecoderConfig::default()).expect("dec")),
        Box::new(FakeRenderer::new(FakeRendererConfig::default()).expect("ren")),
    )
    .expect("ctrl pipeline");

    // 1) 0% loss must emit zero parity packets even on 120+ packet IDR.
    host.set_fec_loss_rate(0.0);
    let low_loss_dgs = next_frame_datagrams(&mut host);
    let low_data_cnt = low_loss_dgs
        .iter()
        .filter(|d| !datagram_header(d).expect("hdr").flags.is_parity())
        .count();
    let low_parity_cnt = low_loss_dgs.len() - low_data_cnt;
    assert!(low_data_cnt >= 120, "130KB 帧应拆分为 >=120 个数据包");
    assert_eq!(low_parity_cnt, 0, "0% 丢包下必须发 0 个冗余包");
    for d in &low_loss_dgs {
        let _ = ctrl.push_datagram(d, 1_000).expect("push clean");
    }
    assert_eq!(ctrl.displayed(), 1);

    // 2) 5% loss partitions 120+ packets into sub-groups of 6; dropping 3 packets
    //    in 3 distinct sub-groups must recover 100% without keyframe request.
    host.set_fec_loss_rate(0.05);
    let fec_dgs = next_frame_datagrams(&mut host);
    let data_cnt = fec_dgs
        .iter()
        .filter(|d| !datagram_header(d).expect("hdr").flags.is_parity())
        .count();
    let parity_cnt = fec_dgs.len() - data_cnt;
    assert!(data_cnt >= 120);
    assert!(
        parity_cnt >= 20,
        "5% 丢包下 120+ 包帧必须拆分为多块子组并产生 >=20 个冗余包（实际 {parity_cnt}）"
    );

    let drop_data_indices = [1usize, 37, 99];
    let mut seen_data_idx = 0usize;
    for d in &fec_dgs {
        let hdr = datagram_header(d).expect("hdr");
        if !hdr.flags.is_parity() {
            let skip = drop_data_indices.contains(&seen_data_idx);
            seen_data_idx += 1;
            if skip {
                continue;
            }
        }
        let _ = ctrl.push_datagram(d, 35_000).expect("push with 3 losses");
    }
    assert_eq!(
        ctrl.displayed(),
        2,
        "120 包帧在不同子组丢失 3 包后 ControllerPipeline 必须 100% 恢复并上屏"
    );
    assert!(!ctrl.take_keyframe_request());
    assert_eq!(ctrl.trace().summary().lost_in_network, 0);

    ctrl.shutdown();
    host.shutdown();
}

#[test]
fn tx_queue_congested_skips_p_frames_pre_encode_while_allowing_idr() {
    let mut host = HostPipeline::with_backends_paced(
        pipeline_cfg(false),
        dynamic_capture(),
        large_fake_encoder(256),
        true,
    )
    .expect("host pipeline");

    // 1) 首帧 IDR 即使在 tx_queue_congested == true 时也必须正常编码放行。
    host.set_tx_queue_congested(true);
    let idr_dgs = next_frame_datagrams(&mut host);
    assert!(
        idr_dgs
            .iter()
            .any(|d| datagram_header(d).expect("hdr").flags.is_idr()),
        "首帧 IDR 不得被 tx_queue_congested 拦截"
    );
    let encoded_after_idr = host.encoded_frame_count();

    // 2) 持续背压期间后续普通 P 帧必须在编码前直接丢弃（encoded_frame_count 不递增，保护参考链）。
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(120);
    let mut now = 20_000u32;
    while std::time::Instant::now() < deadline {
        if let Some(dgs) = host.tick(now).expect("tick under backpressure") {
            assert!(
                dgs.is_empty(),
                "背压期间普通 P 帧不得提交编码产出数据报，实际收到 {} 包",
                dgs.len()
            );
        }
        now = now.wrapping_add(5_000);
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert_eq!(
        host.encoded_frame_count(),
        encoded_after_idr,
        "背压期间普通 P 帧不得送入编码器"
    );

    // 3) 显式 request_idr 在背压下依然放行；解除背压后普通 P 帧立即恢复编码。
    host.request_idr();
    let idr2 = next_frame_datagrams(&mut host);
    assert!(idr2
        .iter()
        .any(|d| datagram_header(d).expect("hdr").flags.is_idr()));

    host.set_tx_queue_congested(false);
    let p_dgs = next_frame_datagrams(&mut host);
    assert!(!p_dgs.is_empty(), "解除背压后普通 P 帧必须立即恢复编码");

    host.shutdown();
}
