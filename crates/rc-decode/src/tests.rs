use super::*;

#[test]
fn default_pipelined_decoder_methods_reject_submit_and_return_none() {
    let mut dec = FakeDecoder::new(FakeDecoderConfig::default()).expect("假解码器配置合法");
    assert!(!dec.supports_pipelined_decode());
    assert_eq!(dec.in_flight_count(), 0);
    assert!(dec
        .recv_decoded(Duration::from_millis(1))
        .expect("recv_decoded 默认返回 Ok(None)")
        .is_none());
    let err = dec
        .submit_decode(1, &[0, 0, 0, 1, 0x65], FrameKind::Idr, Timestamp(50_000))
        .expect_err("不支持流水线的解码器调用 submit_decode 应返回 Err");
    assert!(matches!(err, Error::InvalidConfig(_)));
}
