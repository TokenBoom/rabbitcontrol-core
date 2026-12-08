use super::*;

#[test]
fn config_rejects_zero_fields() {
    let bad_fps = PipelineConfig {
        fps: 0,
        ..PipelineConfig::default()
    };
    assert!(bad_fps.validate().is_err());
    let bad_res = PipelineConfig {
        resolution: Resolution::new(0, 100),
        ..PipelineConfig::default()
    };
    assert!(bad_res.validate().is_err());
    assert!(PipelineConfig::default().validate().is_ok());
}

/// 分片预算的构造期校验：小于 [`MIN_PACKET_PAYLOAD`]（含 0，修复
/// 卡D-1：预算 1 会把 > 64KB 帧放行到 `split_frame` 的 `packet_cnt`
/// assert panic）与超过 [`MAX_PAYLOAD`] 的值必须被
/// [`PipelineConfig::validate`] 拒绝，错误信息带字段名。
#[test]
fn config_rejects_invalid_packet_budget() {
    let zero = PipelineConfig {
        max_packet_payload: 0,
        ..PipelineConfig::default()
    };
    let err = zero.validate().unwrap_err();
    assert!(
        matches!(&err, Error::InvalidConfig(msg) if msg.contains("max_packet_payload")),
        "0 预算应被拒绝且带字段名，实际 {err:?}"
    );

    // 修复卡D-1：预算 1（及其他 < 16 的值）同样被构造期拒绝。
    for too_small in [1usize, 8, 15] {
        let cfg = PipelineConfig {
            max_packet_payload: too_small,
            ..PipelineConfig::default()
        };
        assert!(
            matches!(
                cfg.validate().unwrap_err(),
                Error::InvalidConfig(ref msg) if msg.contains("max_packet_payload")
            ),
            "预算 {too_small} 应被拒绝（split_frame 的 packet_cnt 会溢出 u16）"
        );
    }

    let over = PipelineConfig {
        max_packet_payload: MAX_PAYLOAD + 1,
        ..PipelineConfig::default()
    };
    assert!(
        matches!(
            over.validate().unwrap_err(),
            Error::InvalidConfig(ref msg) if msg.contains("max_packet_payload")
        ),
        "超过 MAX_PAYLOAD 的预算应被拒绝"
    );

    // 边界值：下限 16 与 MAX_PAYLOAD 本身合法（默认值即 MAX_PAYLOAD）。
    PipelineConfig {
        max_packet_payload: MIN_PACKET_PAYLOAD,
        ..PipelineConfig::default()
    }
    .validate()
    .expect("下限 16 合法");
    PipelineConfig {
        max_packet_payload: MAX_PAYLOAD,
        ..PipelineConfig::default()
    }
    .validate()
    .expect("MAX_PAYLOAD 合法");
    assert_eq!(PipelineConfig::default().max_packet_payload, MAX_PAYLOAD);
}

#[test]
fn default_encoder_config_uses_balanced_for_hevc_and_fastest_for_h264() {
    let h264_cfg = PipelineConfig {
        codec: rc_encode::Codec::H264,
        ..PipelineConfig::default()
    };
    assert_eq!(
        default_encoder_config(&h264_cfg).preset,
        rc_encode::Preset::Fastest
    );

    let hevc_cfg = PipelineConfig {
        codec: rc_encode::Codec::Hevc,
        ..PipelineConfig::default()
    };
    assert_eq!(
        default_encoder_config(&hevc_cfg).preset,
        rc_encode::Preset::Balanced
    );
}
