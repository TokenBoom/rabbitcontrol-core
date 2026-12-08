use super::*;
use rc_capture::FrameTexture;

/// 合法配置必须通过校验。
#[test]
fn default_config_passes_validation() {
    assert!(EncoderConfig::default().validate().is_ok());
}

/// E1/E2：违反延迟红线的配置必须被拒绝，且错误信息指明字段。
#[test]
fn validate_rejects_latency_violations() {
    let b_frames = EncoderConfig {
        b_frames: 2,
        ..EncoderConfig::default()
    };
    let err = b_frames.validate().unwrap_err();
    assert!(matches!(err, Error::InvalidConfig(ref msg) if msg.contains("b_frames")));

    let lookahead = EncoderConfig {
        low_latency: false,
        ..EncoderConfig::default()
    };
    let err = lookahead.validate().unwrap_err();
    assert!(
        matches!(err, Error::InvalidConfig(ref msg) if msg.contains("low_latency")),
        "E2：low_latency = false 必须被拒绝，实际 {err:?}"
    );
}

/// 零值参数必须被拒绝（fps / 分辨率 / 码率）。
#[test]
fn validate_rejects_zero_values() {
    assert!(matches!(
        EncoderConfig {
            fps: 0,
            ..EncoderConfig::default()
        }
        .validate(),
        Err(Error::InvalidConfig(ref msg)) if msg.contains("fps")
    ));
    assert!(matches!(
        EncoderConfig {
            resolution: Resolution::new(0, 1080),
            ..EncoderConfig::default()
        }
        .validate(),
        Err(Error::InvalidConfig(ref msg)) if msg.contains("resolution")
    ));
    assert!(matches!(
        EncoderConfig {
            bitrate_bps: 0,
            ..EncoderConfig::default()
        }
        .validate(),
        Err(Error::InvalidConfig(ref msg)) if msg.contains("bitrate_bps")
    ));
}

/// 枚举的规范名固定，诊断脚本按名字解析，不能随意改。
#[test]
fn enum_names_are_stable() {
    assert_eq!(Codec::H264.as_str(), "h264");
    assert_eq!(Codec::Hevc.as_str(), "hevc");
    assert_eq!(Codec::Av1.as_str(), "av1");
    assert_eq!(Codec::parse_lossy("H264"), Some(Codec::H264));
    assert_eq!(Codec::parse_lossy("avc"), Some(Codec::H264));
    assert_eq!(Codec::parse_lossy("h265"), Some(Codec::Hevc));
    assert_eq!(Codec::parse_lossy("HEVC"), Some(Codec::Hevc));
    assert_eq!(Codec::parse_lossy("av1"), Some(Codec::Av1));
    assert_eq!(Codec::parse_lossy("vp9"), None);
    assert_eq!(BitstreamFormat::AnnexB.as_str(), "annexb");
    assert_eq!(BitstreamFormat::Avcc.as_str(), "avcc");
    assert_eq!(BitstreamFormat::Obu.as_str(), "obu");
}

/// 默认流水线编码方法对非流水线编码器保持安全退化语义。
#[test]
fn default_pipelined_encoder_methods_reject_submit_and_return_none() {
    let mut enc = FakeEncoder::new(EncoderConfig::default()).expect("假编码器配置合法");
    assert!(!enc.supports_pipelined_encode());
    assert_eq!(enc.in_flight_count(), 0);
    assert!(enc
        .recv_encoded(Duration::from_millis(1))
        .expect("recv_encoded 默认应返回 Ok(None)")
        .is_none());

    let frame = CapturedFrame {
        texture: FrameTexture::Cpu(rc_types::CpuFrame {
            width: 4,
            height: 4,
            format: rc_types::PixelFormat::Bgra8,
            stride: 16,
            data: vec![0; 64],
        }),
        timestamp: Timestamp(0),
        dirty: None,
        seq: rc_types::CaptureSeq(0),
        is_repeat: false,
        resource_guard: None,
    };
    let err = enc
        .submit_encode(1, &frame, false, Timestamp(50_000))
        .expect_err("不支持流水线的编码器调用 submit_encode 应返回 Err");
    assert!(matches!(err, Error::InvalidConfig(_)));
}

/// `Encoder::set_bitrate_manual` 默认实现应向 `set_bitrate` 转发并沿用合法性校验。
#[test]
fn set_bitrate_manual_defaults_to_set_bitrate() {
    struct ForwardingProbe {
        inner: FakeEncoder,
        seen_set_bitrate: Vec<u32>,
    }
    impl Encoder for ForwardingProbe {
        fn encode(
            &mut self,
            frame: &CapturedFrame,
            force_idr: bool,
            deadline_ts: Timestamp,
        ) -> Result<EncodedFrame> {
            self.inner.encode(frame, force_idr, deadline_ts)
        }
        fn capabilities(&self) -> EncoderCaps {
            self.inner.capabilities()
        }
        fn set_bitrate(&mut self, bps: u32) -> Result<()> {
            self.inner.set_bitrate(bps)?;
            self.seen_set_bitrate.push(bps);
            Ok(())
        }
        fn request_idr(&mut self) {
            self.inner.request_idr()
        }
        fn flush(&mut self) -> Result<Vec<EncodedFrame>> {
            self.inner.flush()
        }
    }

    let mut enc = ForwardingProbe {
        inner: FakeEncoder::new(EncoderConfig::default()).expect("假编码器配置合法"),
        seen_set_bitrate: Vec::new(),
    };
    assert!(matches!(
        enc.set_bitrate_manual(0),
        Err(Error::InvalidConfig(_))
    ));
    enc.set_bitrate_manual(12_000_000)
        .expect("合法手动码率应被默认转发接受");
    assert_eq!(enc.seen_set_bitrate, vec![12_000_000]);
}
