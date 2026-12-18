use super::*;
use rc_types::{CaptureSeq, CpuFrame, PixelFormat, Rect};

/// 构造 4×4 BGRA 的 CPU 采集帧（stride = width * 4，数据合法）。
fn cpu_frame(ts_us: u32, seq: u64) -> CapturedFrame {
    CapturedFrame {
        texture: FrameTexture::Cpu(CpuFrame {
            width: 4,
            height: 4,
            format: PixelFormat::Bgra8,
            stride: 16,
            data: vec![0; 64],
        }),
        timestamp: Timestamp(ts_us),
        dirty: Some(Rect::new(0, 0, 4, 4)),
        seq: CaptureSeq(seq),
        is_repeat: false,
        resource_guard: None,
    }
}

/// 宽裕的截止时间（帧时间戳 + 100ms），让 encode 不因超时失败。
fn relaxed_deadline(ts_us: u32) -> Timestamp {
    Timestamp(ts_us.saturating_add(100_000))
}

/// IDR 语义：首帧强制 IDR；request_idr 让下一帧重新成为关键帧。
#[test]
fn fake_encoder_emits_idr_on_first_frame_and_on_request() {
    let mut enc = FakeEncoder::new(EncoderConfig::default()).expect("配置合法");
    assert!(!enc.capabilities().hardware, "假编码器必须声明为软件编码器");

    // 首帧：即使不请求也必须是 IDR（解码端依赖首帧建参考）。
    let first = enc
        .encode(&cpu_frame(0, 0), false, relaxed_deadline(0))
        .expect("宽裕 deadline 下首帧编码成功");
    assert!(first.is_keyframe);
    assert_eq!(first.kind, FrameKind::Idr);
    assert_eq!(first.data[4] & 0x1f, 5, "IDR 的 NAL type 必须是 5");

    // 第二帧：普通 P 帧。
    let second = enc
        .encode(&cpu_frame(16_667, 1), false, relaxed_deadline(16_667))
        .expect("P 帧编码成功");
    assert!(!second.is_keyframe);
    assert_eq!(second.kind, FrameKind::P);
    assert_eq!(second.data[4] & 0x1f, 1, "非 IDR 的 NAL type 必须是 1");

    // request_idr：下一帧（force_idr = false）重新成为关键帧。
    enc.request_idr();
    let third = enc
        .encode(&cpu_frame(33_334, 2), false, relaxed_deadline(33_334))
        .expect("IDR 请求后的帧编码成功");
    assert!(third.is_keyframe, "request_idr 后下一帧必须是关键帧");
    assert_eq!(third.kind, FrameKind::Idr);

    // 请求已消费：再下一帧回到 P。
    let fourth = enc
        .encode(&cpu_frame(50_001, 3), false, relaxed_deadline(50_001))
        .expect("P 帧编码成功");
    assert!(!fourth.is_keyframe, "IDR 请求不应泄漏到后续帧");
}

/// E4：输出顺序 == 输入顺序，完成时刻与输入时间戳同向前进。
#[test]
fn fake_encoder_preserves_input_order() {
    let cost = 3_000u32;
    let mut enc = FakeEncoder::with_tuning(EncoderConfig::default(), cost, 32).expect("配置合法");
    let timestamps = [0u32, 16_667, 33_334, 50_001];
    let mut prev_done = None;
    for (i, &ts) in timestamps.iter().enumerate() {
        let out = enc
            .encode(&cpu_frame(ts, i as u64), false, relaxed_deadline(ts))
            .expect("宽裕 deadline 下编码成功");
        // 一进一出：每帧恰产出一个输出，完成时刻 = ts + cost。
        assert_eq!(out.encode_done_ts, Timestamp(ts + cost));
        if let Some(p) = prev_done {
            assert!(
                out.encode_done_ts > p,
                "输出完成时刻应随输入前进：{p:?} -> {:?}",
                out.encode_done_ts
            );
        }
        prev_done = Some(out.encode_done_ts);
    }
    assert_eq!(enc.encoded_frames(), 4, "4 帧输入必须恰好 4 次成功编码");
}

/// E3：零内部缓冲，flush 恒返回空。
#[test]
fn fake_encoder_flush_returns_empty() {
    let mut enc = FakeEncoder::new(EncoderConfig::default()).expect("配置合法");
    for i in 0..3 {
        let ts = i * 16_667;
        enc.encode(&cpu_frame(ts, i as u64), false, relaxed_deadline(ts))
            .expect("编码成功");
    }
    assert!(
        enc.flush().expect("flush 不应失败").is_empty(),
        "零输出延迟（E3）下 flush 必须为空——编码器内不应滞留帧"
    );
    // flush 可重复调用，且不影响后续编码。
    assert!(enc.flush().expect("flush 不应失败").is_empty());
    let out = enc
        .encode(&cpu_frame(100_000, 3), false, relaxed_deadline(100_000))
        .expect("flush 后编码继续工作");
    assert!(!out.is_keyframe);
}

/// E5：预计完成时刻超过 deadline_ts 返回 Timeout，不阻塞。
#[test]
fn fake_encoder_times_out_past_deadline() {
    let cost = 5_000u32;
    let mut enc = FakeEncoder::with_tuning(EncoderConfig::default(), cost, 32).expect("配置合法");
    let frame_ts = 100_000u32;

    // 完成时刻 105_000 > deadline 101_000 → 超时，错误携带超出的时长。
    let err = enc
        .encode(&cpu_frame(frame_ts, 0), false, Timestamp(frame_ts + 1_000))
        .expect_err("超过 deadline 必须报 Timeout");
    assert!(
        matches!(err, Error::Timeout(d) if d == Timestamp(frame_ts + cost).saturating_diff(Timestamp(frame_ts + 1_000))),
        "应返回携带超出时长的 Timeout，实际 {err:?}"
    );

    // 恰好赶上（完成时刻 == deadline）不算超时。
    let ok = enc
        .encode(&cpu_frame(frame_ts, 0), false, Timestamp(frame_ts + cost))
        .expect("完成时刻等于 deadline 不算超时");
    assert_eq!(ok.encode_done_ts, Timestamp(frame_ts + cost));

    // 超时的帧没有计入成功数。
    assert_eq!(enc.encoded_frames(), 1);
}

/// 配置校验（E1/E2）与输入校验：非法输入必须在入口被拒绝。
#[test]
fn fake_encoder_rejects_invalid_config_and_frames() {
    // E1：b_frames != 0 在构造期被拒绝。
    let err = FakeEncoder::new(EncoderConfig {
        b_frames: 1,
        ..EncoderConfig::default()
    })
    .unwrap_err();
    assert!(matches!(&err, Error::InvalidConfig(msg) if msg.contains("b_frames")));

    // 输出太小放不下一个 NAL。
    let err = FakeEncoder::with_tuning(EncoderConfig::default(), 1_000, 5).unwrap_err();
    assert!(
        matches!(&err, Error::InvalidConfig(msg) if msg.contains("output size")),
        "过小的输出应被拒绝，实际 {err:?}"
    );

    let mut enc = FakeEncoder::new(EncoderConfig::default()).expect("配置合法");

    // 非 CPU 纹理（macOS / iOS 上可构造 CVPixelBuffer 变体）→ InvalidFrame。
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        let gpu_frame = CapturedFrame {
            texture: FrameTexture::CVPixelBuffer(std::ptr::null_mut()),
            timestamp: Timestamp(0),
            dirty: None,
            seq: CaptureSeq(0),
            is_repeat: false,
            resource_guard: None,
        };
        let err = enc
            .encode(&gpu_frame, false, relaxed_deadline(0))
            .expect_err("软件假编码器必须拒绝 GPU 纹理");
        assert!(matches!(err, Error::InvalidFrame(_)));
    }

    // stride/数据长度不匹配的 CPU 帧 → InvalidFrame（透传 CpuFrame::validate）。
    let bad = CapturedFrame {
        texture: FrameTexture::Cpu(CpuFrame {
            width: 4,
            height: 4,
            format: PixelFormat::Bgra8,
            stride: 16,
            data: vec![0; 63], // 少 1 字节
        }),
        timestamp: Timestamp(0),
        dirty: None,
        seq: CaptureSeq(0),
        is_repeat: false,
        resource_guard: None,
    };
    assert!(matches!(
        enc.encode(&bad, false, relaxed_deadline(0)),
        Err(Error::InvalidFrame(_))
    ));

    // set_bitrate：0 被拒绝，合法值生效。
    assert!(matches!(enc.set_bitrate(0), Err(Error::InvalidConfig(_))));
    enc.set_bitrate(1_000_000).expect("合法码率必须被接受");
    assert_eq!(enc.bitrate_bps(), 1_000_000);
}

#[test]
fn fake_encoder_handles_u32_wraparound_and_u32_max_sentinel() {
    let mut enc = FakeEncoder::with_tuning(EncoderConfig::default(), 5_000, 16).expect("配置合法");
    let ts_before_wrap = u32::MAX - 2_000;
    let deadline_after_wrap = Timestamp(ts_before_wrap.wrapping_add(22_000));
    let out = enc
        .encode(&cpu_frame(ts_before_wrap, 1), false, deadline_after_wrap)
        .expect("跨 u32::MAX 回绕的宽裕 deadline 不得假超时");
    assert_eq!(
        out.encode_done_ts,
        Timestamp(ts_before_wrap.wrapping_add(5_000))
    );

    // 跨回绕但预算不足（仅 3ms < 5ms 耗时）必须准确报 Timeout(2ms)
    let tight_after_wrap = Timestamp(ts_before_wrap.wrapping_add(3_000));
    let err = enc
        .encode(&cpu_frame(ts_before_wrap, 2), false, tight_after_wrap)
        .expect_err("跨回绕超时必须报错");
    assert!(
        matches!(err, Error::Timeout(d) if d == std::time::Duration::from_micros(2_000)),
        "actual: {err:?}"
    );

    // 基准/测试常用的 Timestamp(u32::MAX) 无限哨兵不得误判超时
    enc.encode(&cpu_frame(0, 3), false, Timestamp(u32::MAX))
        .expect("u32::MAX 无限哨兵必须放行");
}
