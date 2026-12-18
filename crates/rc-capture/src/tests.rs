use super::*;
use crate::fake::{FakeBackend, FakeBackendConfig, FakeContent};
use rc_types::{CaptureSeq, DisplayId};

/// 构造 1920×1080、指定内容模式的假后端配置。
fn cfg(content: FakeContent) -> FakeBackendConfig {
    FakeBackendConfig {
        content,
        ..FakeBackendConfig::default()
    }
}

/// 构造并解包假后端（测试配置必然合法，失败即测试自身写错）。
fn backend(content: FakeContent) -> FakeBackend {
    FakeBackend::new(cfg(content)).expect("测试配置必须合法")
}

/// 任务卡 T03：假后端基础行为——按请求的帧率出帧。
#[test]
fn fake_backend_returns_frames_at_requested_rate() {
    for fps in [30u32, 60, 120] {
        let mut b = FakeBackend::new(FakeBackendConfig {
            fps,
            ..cfg(FakeContent::Dynamic)
        })
        .expect("fps > 0 必须合法");
        // 收集逻辑时间第一秒（[0, 1s)）内产出的帧数，应恰好等于 fps。
        let mut frames_in_first_second = 0u32;
        loop {
            let frame = b
                .next_frame(Duration::from_millis(16))
                .expect("动态内容不应出错")
                .expect("动态内容必须持续出帧");
            if frame.timestamp.0 >= 1_000_000 {
                break;
            }
            frames_in_first_second += 1;
        }
        assert_eq!(
            frames_in_first_second, fps,
            "{fps}fps 配置下第一秒应恰好产出 {fps} 帧"
        );
    }
}

/// 任务卡 T03：契约 C1——静止内容不出帧。
#[test]
fn fake_backend_returns_none_when_static() {
    let mut b = backend(FakeContent::Static);
    for _ in 0..3 {
        assert!(
            b.next_frame(Duration::from_millis(16))
                .expect("静止不是错误")
                .is_none(),
            "静止画面 next_frame 必须返回 Ok(None)，不能编造帧"
        );
    }
    // 静止不等于失效：不应上报 invalidation。
    assert_eq!(b.poll_invalidation(), None);
}

/// 任务卡 T03：契约 C4——失效原因到 recoverable 标志的错误映射。
#[test]
fn capture_error_recoverable_flag_maps_correctly() {
    // 所有已知失效都可重建恢复（C4：ACCESS_LOST 明确要求 recoverable）。
    for reason in [
        InvalidationReason::ResolutionChanged,
        InvalidationReason::DisplayChanged,
        InvalidationReason::SessionLocked,
        InvalidationReason::AccessLost,
        InvalidationReason::DeviceRemoved,
        InvalidationReason::HdrToggled,
    ] {
        let err = reason.to_capture_error("injected");
        assert!(
            matches!(
                err,
                Error::Capture {
                    recoverable: true,
                    ..
                }
            ),
            "{reason:?} 应映射为 recoverable = true"
        );
        assert!(!err.is_fatal(), "{reason:?} 可恢复错误不应判为致命");
    }
    // 未知失效按致命处理。
    let unknown = InvalidationReason::Unknown.to_capture_error("injected");
    assert!(matches!(
        unknown,
        Error::Capture {
            recoverable: false,
            ..
        }
    ));
    assert!(unknown.is_fatal(), "Unknown 应判为致命");

    // 全链路验证：注入 ACCESS_LOST 后 next_frame 返回 recoverable 错误，
    // poll_invalidation 上报原因（直到 rebuild）。
    let mut b = backend(FakeContent::Dynamic);
    b.inject_access_lost();
    let err = b
        .next_frame(Duration::from_millis(16))
        .expect_err("注入后必须报错");
    assert!(
        matches!(
            err,
            Error::Capture {
                recoverable: true,
                ..
            }
        ),
        "注入的 ACCESS_LOST 应产生 recoverable = true 的错误，实际 {err:?}"
    );
    assert!(!err.is_fatal());
    assert_eq!(
        b.poll_invalidation(),
        Some(InvalidationReason::AccessLost),
        "失效必须同时能被 poll_invalidation 观测到"
    );
}

/// 任务卡 T03：契约 C5——rebuild 幂等，可连续调用。
#[test]
fn rebuild_is_idempotent_on_fake() {
    let mut b = backend(FakeContent::Dynamic);
    b.inject_access_lost();
    // 连续 rebuild 三次：全部成功，且不产生叠加副作用。
    for i in 0..3 {
        assert!(
            b.rebuild().is_ok(),
            "第 {} 次 rebuild 必须成功（C5 幂等）",
            i + 1
        );
    }
    assert_eq!(b.rebuild_count(), 3);
    assert_eq!(b.poll_invalidation(), None, "重建后失效状态应被清除");
    // 重建后采集恢复。
    assert!(
        b.next_frame(Duration::from_millis(16))
            .expect("重建后不应出错")
            .is_some(),
        "重建后必须恢复出帧"
    );
}

/// 任务卡 T03：越界脏区必须被裁剪到分辨率内。
#[test]
fn dirty_rects_are_clipped_to_bounds() {
    // 部分越界：只保留落在 1920×1080 内的部分。
    let mut b = FakeBackend::new(FakeBackendConfig {
        dirty_rect: Some(Rect::new(1900, 1070, 100, 100)),
        ..cfg(FakeContent::Dynamic)
    })
    .expect("配置合法");
    let frame = b
        .next_frame(Duration::from_millis(16))
        .expect("动态内容")
        .expect("必须出帧");
    assert_eq!(
        frame.dirty,
        Some(Rect::new(1900, 1070, 20, 10)),
        "越界脏区应被裁剪到 1920×1080 内"
    );
    assert_eq!(
        b.last_dirty_rects(),
        &[Rect::new(1900, 1070, 20, 10)],
        "last_dirty_rects 应同步承载裁剪后的真实脏区矩形"
    );

    // 完全越界：裁剪后为空，应报告为 None（空区域不送编码）。
    let mut b = FakeBackend::new(FakeBackendConfig {
        dirty_rect: Some(Rect::new(5000, 5000, 10, 10)),
        ..cfg(FakeContent::Dynamic)
    })
    .expect("配置合法");
    let frame = b
        .next_frame(Duration::from_millis(16))
        .expect("动态内容")
        .expect("必须出帧");
    assert_eq!(frame.dirty, None, "完全越界的脏区裁剪为空后应报 None");
    assert!(
        b.last_dirty_rects().is_empty(),
        "完全越界脏区裁剪为空后 last_dirty_rects 必须为空"
    );
}

/// 任务卡 T03：契约 C2——时间戳（内容变化时刻）单调递增。
#[test]
fn frame_timestamp_is_monotonic() {
    let mut b = backend(FakeContent::Dynamic);
    let mut prev = None;
    for _ in 0..200 {
        let frame = b
            .next_frame(Duration::from_millis(16))
            .expect("动态内容")
            .expect("必须出帧");
        if let Some(p) = prev {
            assert!(
                frame.timestamp > p,
                "时间戳必须严格递增：{} -> {}",
                p.0,
                frame.timestamp.0
            );
        }
        prev = Some(frame.timestamp);
    }
}

/// 任务卡 T03：seq 语义——重复帧也占用（递增）采集序号。
#[test]
fn capture_seq_increases_even_for_repeats() {
    let mut b = backend(FakeContent::Repeat);
    let first = b
        .next_frame(Duration::from_millis(16))
        .expect("Repeat 模式")
        .expect("首帧是新内容");
    assert!(!first.is_repeat, "首帧是新内容，不是重复帧");

    let mut prev_seq = first.seq;
    let prev_ts = first.timestamp;
    for _ in 0..4 {
        let frame = b
            .next_frame(Duration::from_millis(16))
            .expect("Repeat 模式")
            .expect("Repeat 模式持续交帧");
        assert!(frame.is_repeat, "首帧之后应标记为重复帧");
        assert_eq!(frame.timestamp, prev_ts, "内容未变，时间戳不应前进");
        assert!(
            frame.seq > prev_seq,
            "重复帧的采集序号也必须递增：{prev_seq} -> {}",
            frame.seq
        );
        prev_seq = frame.seq;
    }
    // seq 从 0 连续递增，没有跳号。
    assert_eq!(first.seq, CaptureSeq(0));
    assert_eq!(prev_seq, CaptureSeq(4));
}

/// 显示器信息原样透传（含 id）。
#[test]
fn fake_backend_reports_display_info() {
    let b = backend(FakeContent::Static);
    let info = b.display_info();
    assert_eq!(info.id, DisplayId(0));
    assert_eq!(info.resolution, Resolution::new(1920, 1080));
    assert!((info.scale - 1.0).abs() < f32::EPSILON);
    assert!(!info.hdr);
}

#[test]
fn fake_backend_wraps_timestamp_across_u32_max() {
    let mut b = backend(FakeContent::Dynamic);
    let start = u32::MAX - 5_000;
    b.set_next_content_ts_for_test(start);
    let f1 = b
        .next_frame(Duration::from_millis(16))
        .expect("dynamic")
        .expect("frame 1");
    let f2 = b
        .next_frame(Duration::from_millis(16))
        .expect("dynamic")
        .expect("frame 2");
    assert_eq!(f1.timestamp, Timestamp(start));
    assert_eq!(
        f2.timestamp,
        Timestamp(start.wrapping_add(16_667)),
        "FakeBackend 跨 u32::MAX 必须模回绕而非饱和到 u32::MAX"
    );
    assert_ne!(f2.timestamp, Timestamp(u32::MAX));
}
