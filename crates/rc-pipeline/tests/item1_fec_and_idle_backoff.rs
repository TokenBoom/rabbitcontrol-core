//! Item 1 (Core P1-6) 回归测试：`set_fec_loss_rate` 走纯原子更新，绝不塞满 8 槽 `enc_cmd` 命令通道。

use rc_capture::{DisplayInfo, FakeBackend, FakeBackendConfig, FakeContent};
use rc_encode::{EncoderConfig, FakeEncoder};
use rc_pipeline::{HostPipeline, PipelineConfig};
use rc_types::{DisplayId, Resolution};

#[test]
fn set_fec_loss_rate_does_not_flood_enc_cmd_channel() {
    let res = Resolution::new(128, 128);
    let pcfg = PipelineConfig {
        resolution: res,
        fps: 60,
        bitrate_bps: 4_000_000,
        prefer_hardware: false,
        ..PipelineConfig::default()
    };
    let capture = Box::new(
        FakeBackend::new(FakeBackendConfig {
            display: DisplayInfo {
                id: DisplayId(0),
                resolution: res,
                scale: 1.0,
                hdr: false,
            },
            content: FakeContent::Static,
            ..FakeBackendConfig::default()
        })
        .expect("fake capture"),
    );
    let encoder = Box::new(
        FakeEncoder::new(EncoderConfig {
            resolution: res,
            fps: 60,
            bitrate_bps: 4_000_000,
            ..EncoderConfig::default()
        })
        .expect("fake encoder"),
    );
    let mut pipeline = HostPipeline::with_backends(pcfg, capture, encoder).expect("pipeline");

    // 连续高频更新 100 次不同丢包率（远超 8 槽 enc_cmd 容量），绝不能塞满命令通道。
    for i in 1..=100u32 {
        pipeline.set_fec_loss_rate((i as f32) / 1000.0);
    }
    assert!((pipeline.fec_loss_rate() - 0.1).abs() < 1e-6);

    // 紧接着下发码率命令必须成功，零通道溢出错误。
    pipeline
        .set_bitrate(8_000_000)
        .expect("set_bitrate must succeed after 100 set_fec_loss_rate updates");

    // 非有限值按 0.0 安全处理。
    pipeline.set_fec_loss_rate(f32::NAN);
    assert_eq!(pipeline.fec_loss_rate(), 0.0);
    pipeline.set_fec_loss_rate(2.5);
    assert_eq!(pipeline.fec_loss_rate(), 1.0);

    pipeline.shutdown();
}
