use super::*;
use std::time::Duration;

/// 64×64 的测试配置（小分辨率，测试瞬时）。
fn cfg() -> FakeDecoderConfig {
    FakeDecoderConfig {
        resolution: Resolution::new(64, 64),
        ..FakeDecoderConfig::default()
    }
}

/// 构造带标记的假码流：前 8 字节 = 帧序号（小端），其后零填充。
fn bitstream(tag: u64) -> Vec<u8> {
    let mut data = tag.to_le_bytes().to_vec();
    data.extend_from_slice(&[0u8; 8]);
    data
}

/// 宽裕的截止时间（任何合理配置下都不超时）。
fn relaxed_deadline() -> Timestamp {
    Timestamp(10_000_000)
}

/// 读取解码输出的帧标记（透传通道的前 8 字节）。
fn tag_of(frame: &DecodedFrame) -> u64 {
    #[allow(unreachable_patterns)]
    match &frame.texture {
        FrameTexture::Cpu(cpu) => {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&cpu.data[..8]);
            u64::from_le_bytes(buf)
        }
        _ => panic!("假解码器只输出 CPU 纹理"),
    }
}

/// 任务卡 T05（D4）：缺参考帧时返回 NeedKeyframe 并置位标志，不 panic。
#[test]
fn fake_decoder_returns_need_keyframe_on_missing_ref() {
    // 场景一：入会时首帧 IDR 被丢（drop_first_n = 1）。
    let mut dec = FakeDecoder::new(FakeDecoderConfig {
        drop_first_n: 1,
        ..cfg()
    })
    .expect("配置合法");
    assert!(dec.needs_keyframe(), "从未解出 IDR：初始即缺关键帧");
    match dec
        .decode(&bitstream(0), FrameKind::Idr, relaxed_deadline())
        .expect("丢弃不是错误")
    {
        DecodeOutput::Nothing => {}
        other => panic!("被丢弃的帧应返回 Nothing，实际 {other:?}"),
    }
    assert!(dec.needs_keyframe(), "IDR 被丢后仍缺关键帧");
    // 后续 P 帧缺参考：NeedKeyframe，不 panic（D4）。
    assert!(matches!(
        dec.decode(&bitstream(1), FrameKind::P, relaxed_deadline()),
        Ok(DecodeOutput::NeedKeyframe)
    ));
    assert!(dec.needs_keyframe());
    // 断链是粘性的：下一个 P 帧同样解不出。
    assert!(matches!(
        dec.decode(&bitstream(2), FrameKind::P, relaxed_deadline()),
        Ok(DecodeOutput::NeedKeyframe)
    ));
    // IDR 到达：链重建，正常出帧，标志清除。
    match dec
        .decode(&bitstream(3), FrameKind::Idr, relaxed_deadline())
        .expect("IDR 必须解出")
    {
        DecodeOutput::Frame(f) => assert_eq!((f.width, f.height), (64, 64)),
        other => panic!("IDR 应解出帧，实际 {other:?}"),
    }
    assert!(!dec.needs_keyframe(), "解出 IDR 后关键帧请求必须清除");
    assert!(matches!(
        dec.decode(&bitstream(4), FrameKind::P, relaxed_deadline()),
        Ok(DecodeOutput::Frame(_))
    ));

    // 场景二：中途丢一个 P 帧（第 1 帧的参考没送到）。
    let mut dec = FakeDecoder::new(FakeDecoderConfig {
        break_ref_chain_at: Some(1),
        ..cfg()
    })
    .expect("配置合法");
    assert!(matches!(
        dec.decode(&bitstream(0), FrameKind::Idr, relaxed_deadline()),
        Ok(DecodeOutput::Frame(_))
    ));
    assert!(!dec.needs_keyframe());
    assert!(
        matches!(
            dec.decode(&bitstream(1), FrameKind::P, relaxed_deadline()),
            Ok(DecodeOutput::NeedKeyframe)
        ),
        "参考丢失的 P 帧必须返回 NeedKeyframe，不 panic"
    );
    assert!(dec.needs_keyframe());
    assert!(
        matches!(
            dec.decode(&bitstream(2), FrameKind::P, relaxed_deadline()),
            Ok(DecodeOutput::NeedKeyframe)
        ),
        "断链持续到下一个 IDR"
    );
    assert!(matches!(
        dec.decode(&bitstream(3), FrameKind::Idr, relaxed_deadline()),
        Ok(DecodeOutput::Frame(_))
    ));
    assert!(!dec.needs_keyframe());
}

/// 任务卡 T05（D5）：进一出一，输出顺序 == 输入顺序。
#[test]
fn fake_decoder_outputs_in_order() {
    let cost = 3_000u32;
    let mut dec = FakeDecoder::new(FakeDecoderConfig {
        decode_cost_us: cost,
        ..cfg()
    })
    .expect("配置合法");
    let kinds = [FrameKind::Idr, FrameKind::P, FrameKind::P, FrameKind::P];
    let mut prev_done = None;
    for (i, &kind) in kinds.iter().enumerate() {
        let out = dec
            .decode(&bitstream(i as u64), kind, relaxed_deadline())
            .expect("链完整时必须解出");
        let frame = match out {
            DecodeOutput::Frame(f) => f,
            other => panic!("第 {i} 帧应进一出一，实际 {other:?}"),
        };
        // 标记透传：输出携带输入的帧序号 → 输出顺序 == 输入顺序。
        assert_eq!(
            tag_of(&frame),
            i as u64,
            "输出第 {i} 帧的标记必须与输入一致（不得乱序交付）"
        );
        let done = frame.decode_done_ts;
        assert_eq!(done, Timestamp(cost * (i as u32 + 1)), "完成时刻逐帧推进");
        if let Some(p) = prev_done {
            assert!(done > p, "完成时刻必须严格递增：{p:?} -> {done:?}");
        }
        prev_done = Some(done);
    }
    assert_eq!(dec.frames_output(), 4, "4 帧输入恰好 4 帧输出（进一出一）");
    assert_eq!(dec.frames_received(), 4);
}

/// 任务卡 T05：deadline 语义——预计完成超过截止返回 Timeout、不阻塞、
/// 不改变内部状态；恰好赶上不算超时。
#[test]
fn decoder_deadline_timeout() {
    let cost = 5_000u32;
    let mut dec = FakeDecoder::new(FakeDecoderConfig {
        decode_cost_us: cost,
        ..cfg()
    })
    .expect("配置合法");
    let data = bitstream(0);

    // 完成时刻 5000 > deadline 3000 → 超时，携带超出的 2000µs。
    let err = dec
        .decode(&data, FrameKind::Idr, Timestamp(3_000))
        .expect_err("超过 deadline 必须报 Timeout");
    assert!(
        matches!(err, Error::Timeout(d) if d == Duration::from_micros(2_000)),
        "应返回携带超出时长的 Timeout，实际 {err:?}"
    );
    // 超时路径不消费帧、不推进时钟。
    assert_eq!(dec.frames_received(), 0);
    assert_eq!(dec.clock(), Timestamp(0));

    // 恰好赶上（完成时刻 == deadline）不算超时。
    let ok = dec
        .decode(&data, FrameKind::Idr, Timestamp(cost))
        .expect("完成时刻等于 deadline 必须成功");
    match ok {
        DecodeOutput::Frame(f) => assert_eq!(f.decode_done_ts, Timestamp(cost)),
        other => panic!("IDR 应解出帧，实际 {other:?}"),
    }
    assert_eq!(dec.clock(), Timestamp(cost));

    // 下一帧的完成时刻在上一帧基础上继续推进。
    let next = dec
        .decode(&bitstream(1), FrameKind::P, Timestamp(3 * cost))
        .expect("宽裕 deadline 必须成功");
    match next {
        DecodeOutput::Frame(f) => assert_eq!(f.decode_done_ts, Timestamp(2 * cost)),
        other => panic!("P 帧应解出，实际 {other:?}"),
    }
}
