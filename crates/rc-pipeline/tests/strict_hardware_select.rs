//! 严格硬件采集/编码工厂（`select_hardware_capture_labeled` / `select_hardware_encoder_labeled`）契约测试。

use rc_encode::Codec;
use rc_pipeline::{
    select_hardware_capture_labeled, select_hardware_encoder_labeled, PipelineConfig,
};
use rc_types::Error;

#[test]
fn strict_hardware_selectors_error_without_registered_provider_never_fallback_fake() {
    let cfg = PipelineConfig {
        prefer_hardware: true,
        codec: Codec::Hevc,
        ..PipelineConfig::default()
    };

    let enc_err = match select_hardware_encoder_labeled(&cfg) {
        Ok((_, label)) => panic!("未注册硬件提供者时绝不能返回编码后端，实际 {label}"),
        Err(err) => err,
    };
    assert!(
        matches!(enc_err, Error::InvalidConfig(ref m) if m.contains("no hardware encoder provider registered")),
        "select_hardware_encoder_labeled 应返回明确的 InvalidConfig 错误，实际 {enc_err:?}"
    );

    let cap_err = match select_hardware_capture_labeled(&cfg) {
        Ok((_, label)) => panic!("未注册硬件提供者时绝不能返回采集后端，实际 {label}"),
        Err(err) => err,
    };
    assert!(
        matches!(cap_err, Error::InvalidConfig(ref m) if m.contains("no hardware capture provider registered")),
        "select_hardware_capture_labeled 应返回明确的 InvalidConfig 错误，实际 {cap_err:?}"
    );
}
