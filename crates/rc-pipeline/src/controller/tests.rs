use super::async_worker::MAX_PIPELINED_DECODE_IN_FLIGHT;
use super::*;
use rc_capture::FrameTexture;
use rc_decode::{DecodeOutput, DecodeSubmitStatus, DecodedFrame, Decoder};
use rc_proto::{split_frame_with_flags, HeaderFlags};
use rc_render::{FakeRenderer, FakeRendererConfig};
use rc_types::{CpuFrame, PixelFormat};
use std::sync::atomic::AtomicUsize;
use std::time::{Duration, Instant};

struct MockPipelinedDecoder {
    in_flight: VecDeque<(u64, FrameKind)>,
    max_observed_in_flight: Arc<AtomicUsize>,
    seen_idr: bool,
}

impl Decoder for MockPipelinedDecoder {
    fn decode(
        &mut self,
        _data: &[u8],
        _kind: FrameKind,
        _deadline_ts: Timestamp,
    ) -> Result<DecodeOutput> {
        panic!("pipelined async worker should call submit_decode/recv_decoded");
    }

    fn needs_keyframe(&self) -> bool {
        !self.seen_idr
    }

    fn flush(&mut self) -> Result<()> {
        self.in_flight.clear();
        Ok(())
    }

    fn supports_pipelined_decode(&self) -> bool {
        true
    }

    fn submit_decode(
        &mut self,
        token: u64,
        _data: &[u8],
        kind: FrameKind,
        _deadline_ts: Timestamp,
    ) -> Result<DecodeSubmitStatus> {
        if !self.seen_idr && kind != FrameKind::Idr {
            return Ok(DecodeSubmitStatus::NeedKeyframe);
        }
        if self.in_flight.len() >= MAX_PIPELINED_DECODE_IN_FLIGHT {
            return Err(Error::Decoder("pipelined decode limit exceeded".into()));
        }
        if kind == FrameKind::Idr {
            self.seen_idr = true;
        }
        self.in_flight.push_back((token, kind));
        let cur = self.in_flight.len();
        self.max_observed_in_flight.fetch_max(cur, Ordering::SeqCst);
        Ok(DecodeSubmitStatus::Submitted)
    }

    fn recv_decoded(&mut self, timeout: Duration) -> Result<Option<(u64, Result<DecodeOutput>)>> {
        if self.in_flight.is_empty() {
            return Ok(None);
        }
        if timeout.is_zero() && self.in_flight.len() < 2 {
            // 延迟首次非阻塞回收，便于验证双帧并发提交。
            return Ok(None);
        }
        let Some((token, _)) = self.in_flight.pop_front() else {
            return Ok(None);
        };
        Ok(Some((
            token,
            Ok(DecodeOutput::Frame(DecodedFrame {
                texture: FrameTexture::Cpu(CpuFrame {
                    width: 4,
                    height: 4,
                    format: PixelFormat::Bgra8,
                    stride: 16,
                    data: vec![0; 64],
                }),
                decode_done_ts: Timestamp(100),
                width: 4,
                height: 4,
            })),
        )))
    }

    fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }
}

/// 可配置行为的假流水线解码器：用于验证致命错误结案、失步回收与卡死停机超时。
struct FaultyPipelinedDecoder {
    in_flight: VecDeque<u64>,
    fail_fatal_on_token: Option<u64>,
    fail_nonfatal_on_token: Option<u64>,
    drop_internally_on_submit: bool,
    stall_forever: bool,
    /// 在途帧数首次达到该阈值前暂不释放任何输出，确保双帧并发用例与调度无关。
    min_in_flight_to_release: usize,
    released: bool,
    flushed: Arc<AtomicUsize>,
    submitted: Arc<AtomicUsize>,
}

impl FaultyPipelinedDecoder {
    fn new() -> (Self, Arc<AtomicUsize>) {
        let flushed = Arc::new(AtomicUsize::new(0));
        let submitted = Arc::new(AtomicUsize::new(0));
        (
            Self {
                in_flight: VecDeque::new(),
                fail_fatal_on_token: None,
                fail_nonfatal_on_token: None,
                drop_internally_on_submit: false,
                stall_forever: false,
                min_in_flight_to_release: 1,
                released: false,
                flushed: Arc::clone(&flushed),
                submitted,
            },
            flushed,
        )
    }

    fn submitted_counter(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.submitted)
    }
}

impl Decoder for FaultyPipelinedDecoder {
    fn decode(
        &mut self,
        _data: &[u8],
        _kind: FrameKind,
        _deadline_ts: Timestamp,
    ) -> Result<DecodeOutput> {
        unreachable!()
    }

    fn needs_keyframe(&self) -> bool {
        false
    }

    fn flush(&mut self) -> Result<()> {
        self.in_flight.clear();
        self.flushed.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn supports_pipelined_decode(&self) -> bool {
        true
    }

    fn submit_decode(
        &mut self,
        token: u64,
        _data: &[u8],
        _kind: FrameKind,
        _deadline_ts: Timestamp,
    ) -> Result<DecodeSubmitStatus> {
        self.submitted.fetch_add(1, Ordering::Release);
        if self.drop_internally_on_submit {
            // 模拟底层静默丢弃在途帧（制造上层/底层失步：上层以为在途，底层 in_flight_count == 0）
            self.in_flight.clear();
            return Ok(DecodeSubmitStatus::Submitted);
        }
        self.in_flight.push_back(token);
        Ok(DecodeSubmitStatus::Submitted)
    }

    fn recv_decoded(&mut self, timeout: Duration) -> Result<Option<(u64, Result<DecodeOutput>)>> {
        if self.stall_forever {
            if !timeout.is_zero() {
                std::thread::sleep(timeout.min(Duration::from_millis(5)));
            }
            return Ok(None);
        }
        if self.in_flight.is_empty() {
            return Ok(None);
        }
        if !self.released {
            if self.in_flight.len() < self.min_in_flight_to_release {
                if !timeout.is_zero() {
                    std::thread::sleep(timeout.min(Duration::from_millis(2)));
                }
                return Ok(None);
            }
            self.released = true;
        }
        if timeout.is_zero() && self.in_flight.len() < 2 {
            return Ok(None);
        }
        let Some(token) = self.in_flight.pop_front() else {
            return Ok(None);
        };
        if self.fail_fatal_on_token == Some(token) {
            return Ok(Some((token, Err(Error::Decoder("fatal unit".into())))));
        }
        if self.fail_nonfatal_on_token == Some(token) {
            return Ok(Some((token, Err(Error::Timeout(Duration::from_millis(5))))));
        }
        Ok(Some((
            token,
            Ok(DecodeOutput::Frame(DecodedFrame {
                texture: FrameTexture::Cpu(CpuFrame {
                    width: 4,
                    height: 4,
                    format: PixelFormat::Bgra8,
                    stride: 16,
                    data: vec![0; 64],
                }),
                decode_done_ts: Timestamp(100),
                width: 4,
                height: 4,
            })),
        )))
    }

    fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }
}

fn push_test_frame(ctrl: &mut ControllerPipeline, seq: u64, kind: FrameKind) {
    let pkts = split_frame_with_flags(
        FrameSeq(seq),
        kind,
        HeaderFlags::empty(),
        Timestamp((seq as u32) * 16_000),
        Timestamp((seq as u32) * 16_000 + 100),
        seq as u16,
        &[0, 0, 0, 1, 0x65, seq as u8],
        1200,
    );
    for d in &pkts {
        let _ = ctrl.push_datagram(d, (seq as u32) * 16_000 + 200);
    }
}

#[test]
fn pipelined_fatal_error_finishes_remaining_in_flight_frames_without_leak() {
    let (mut dec, _) = FaultyPipelinedDecoder::new();
    dec.fail_fatal_on_token = Some(1);
    dec.min_in_flight_to_release = 2;
    let ren = FakeRenderer::new(FakeRendererConfig::default()).expect("假渲染器");
    let cfg = PipelineConfig {
        async_decode: true,
        ..PipelineConfig::default()
    };
    let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(ren))
        .expect("controller init");

    push_test_frame(&mut ctrl, 1, FrameKind::Idr);
    push_test_frame(&mut ctrl, 2, FrameKind::P);
    let dl = Instant::now() + Duration::from_secs(3);
    while Instant::now() < dl {
        let _ = ctrl.take_keyframe_request();
        if ctrl.has_fatal_error() && ctrl.trace().summary().decode_errors >= 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    ctrl.shutdown();

    let sum = ctrl.trace().summary();
    assert_eq!(sum.unfinished, 0, "致命错误后剩余在途帧也必须结案: {sum:?}");
    assert!(sum.decode_errors >= 2, "两帧均应记录 DecodeError: {sum:?}");
}

#[test]
fn pipelined_desync_reaps_orphans_and_requests_keyframe() {
    let (mut dec, _) = FaultyPipelinedDecoder::new();
    dec.drop_internally_on_submit = true;
    let ren = FakeRenderer::new(FakeRendererConfig::default()).expect("假渲染器");
    let cfg = PipelineConfig {
        async_decode: true,
        ..PipelineConfig::default()
    };
    let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(ren))
        .expect("controller init");

    push_test_frame(&mut ctrl, 1, FrameKind::Idr);
    push_test_frame(&mut ctrl, 2, FrameKind::P);

    let dl = Instant::now() + Duration::from_secs(1);
    let mut saw_kf = false;
    while Instant::now() < dl {
        if ctrl.take_keyframe_request() {
            saw_kf = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(saw_kf, "底层在途失步后应回收孤儿并请求关键帧");
    ctrl.shutdown();
    let sum = ctrl.trace().summary();
    assert_eq!(sum.unfinished, 0, "失步回收后不得有未完结帧: {sum:?}");
}

#[test]
fn pipelined_per_frame_nonfatal_error_preserves_sibling_frame() {
    let (mut dec, _) = FaultyPipelinedDecoder::new();
    dec.fail_nonfatal_on_token = Some(1);
    dec.min_in_flight_to_release = 2;
    let ren = FakeRenderer::new(FakeRendererConfig::default()).expect("假渲染器");
    let cfg = PipelineConfig {
        async_decode: true,
        ..PipelineConfig::default()
    };
    let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(ren))
        .expect("controller init");

    push_test_frame(&mut ctrl, 1, FrameKind::Idr);
    push_test_frame(&mut ctrl, 2, FrameKind::P);

    let dl = Instant::now() + Duration::from_secs(1);
    while ctrl.displayed() < 1 && Instant::now() < dl {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(ctrl.displayed(), 1, "帧 1 非致命失败后帧 2 仍应正常上屏");
    ctrl.shutdown();
    let sum = ctrl.trace().summary();
    assert_eq!(sum.unfinished, 0);
    assert_eq!(sum.decode_errors, 1);
}

#[test]
fn pipelined_stalled_decoder_with_queued_slot_shuts_down_within_budget() {
    let (mut dec, flushed) = FaultyPipelinedDecoder::new();
    dec.stall_forever = true;
    let submitted = dec.submitted_counter();
    let ren = FakeRenderer::new(FakeRendererConfig::default()).expect("假渲染器");
    let cfg = PipelineConfig {
        async_decode: true,
        ..PipelineConfig::default()
    };
    let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(ren))
        .expect("controller init");

    // 塞满 2 帧在途 + 2 帧排队（总深度受 ASYNC_DECODE_TOTAL_CAP=4 约束）+ 溢出帧被拒
    push_test_frame(&mut ctrl, 1, FrameKind::Idr);
    push_test_frame(&mut ctrl, 2, FrameKind::P);
    let submit_dl = Instant::now() + Duration::from_secs(3);
    while submitted.load(Ordering::Acquire) < 2 && Instant::now() < submit_dl {
        std::thread::yield_now();
    }
    assert!(
        submitted.load(Ordering::Acquire) >= 2,
        "前两帧必须在 3s 内进入解码器在途槽"
    );
    push_test_frame(&mut ctrl, 3, FrameKind::P);
    push_test_frame(&mut ctrl, 4, FrameKind::P);

    let t0 = Instant::now();
    ctrl.shutdown();
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_secs(4),
        "卡死解码器停机不应永久阻塞，实际耗时 {elapsed:?}"
    );
    assert!(
        flushed.load(Ordering::SeqCst) >= 1,
        "超时停机应调用 decoder.flush()"
    );
    let sum = ctrl.trace().summary();
    assert_eq!(sum.unfinished, 0, "停机后全部在途与排队帧均须结案: {sum:?}");
}

#[test]
fn async_controller_uses_2deep_pipelined_decode_and_drains_cleanly() {
    let max_obs = Arc::new(AtomicUsize::new(0));
    let dec = MockPipelinedDecoder {
        in_flight: VecDeque::new(),
        max_observed_in_flight: Arc::clone(&max_obs),
        seen_idr: false,
    };
    let ren = FakeRenderer::new(FakeRendererConfig::default()).expect("假渲染器配置合法");
    let cfg = PipelineConfig {
        async_decode: true,
        ..PipelineConfig::default()
    };
    let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(ren))
        .expect("controller init");

    // 第 0 帧：首帧前 P 帧触发 NeedKeyframe（不占用在途槽）
    let p0 = split_frame_with_flags(
        FrameSeq(0),
        FrameKind::P,
        HeaderFlags::empty(),
        Timestamp(100),
        Timestamp(120),
        0,
        &[1, 2, 3, 4],
        1200,
    );
    for d in &p0 {
        ctrl.push_datagram(d, 200).expect("push p0");
    }
    // 投递 IDR 后按 2 帧微突发节奏推送 4 个 P 帧（不超出 ASYNC_DECODE_QUEUE_CAP=2），
    // 确定性验证 2-deep 并发在途与 shutdown 排空。
    let push_frame = |ctrl: &mut ControllerPipeline, seq: u64, kind: FrameKind| {
        let pkts = split_frame_with_flags(
            FrameSeq(seq),
            kind,
            HeaderFlags::empty(),
            Timestamp((seq as u32) * 16_000),
            Timestamp((seq as u32) * 16_000 + 100),
            seq as u16,
            &[0, 0, 0, 1, 0x65, seq as u8],
            1200,
        );
        for d in &pkts {
            ctrl.push_datagram(d, (seq as u32) * 16_000 + 200)
                .expect("push frame");
        }
    };
    push_frame(&mut ctrl, 1, FrameKind::Idr);
    let wait_displayed = |ctrl: &mut ControllerPipeline, target: u64| {
        let dl = Instant::now() + Duration::from_secs(2);
        while ctrl.displayed() < target && Instant::now() < dl {
            std::thread::sleep(Duration::from_millis(2));
        }
    };
    wait_displayed(&mut ctrl, 1);

    push_frame(&mut ctrl, 2, FrameKind::P);
    push_frame(&mut ctrl, 3, FrameKind::P);
    wait_displayed(&mut ctrl, 3);

    push_frame(&mut ctrl, 4, FrameKind::P);
    push_frame(&mut ctrl, 5, FrameKind::P);
    wait_displayed(&mut ctrl, 5);

    ctrl.shutdown();

    let sum = ctrl.trace().summary();
    assert_eq!(sum.unfinished, 0, "shutdown 后不得有未完结帧");
    assert_eq!(ctrl.displayed(), 5, "5 帧（1 IDR + 4 P）应全部解码上屏");
    assert!(
        max_obs.load(Ordering::SeqCst) <= MAX_PIPELINED_DECODE_IN_FLIGHT,
        "在途帧数不得超过铁律 1 上限 2"
    );
}

struct CountingDecoder {
    calls: Arc<AtomicUsize>,
    inner: rc_decode::FakeDecoder,
}

impl CountingDecoder {
    fn new(calls: Arc<AtomicUsize>) -> Self {
        Self {
            calls,
            inner: rc_decode::FakeDecoder::new(rc_decode::FakeDecoderConfig {
                resolution: rc_types::Resolution::new(64, 64),
                decode_cost_us: 100,
                ..rc_decode::FakeDecoderConfig::default()
            })
            .expect("fake decoder"),
        }
    }
}

impl Decoder for CountingDecoder {
    fn decode(
        &mut self,
        data: &[u8],
        kind: FrameKind,
        deadline_ts: Timestamp,
    ) -> Result<DecodeOutput> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.decode(data, kind, deadline_ts)
    }

    fn needs_keyframe(&self) -> bool {
        self.inner.needs_keyframe()
    }

    fn flush(&mut self) -> Result<()> {
        self.inner.flush()
    }
}

fn push_frame_with_flags(
    ctrl: &mut ControllerPipeline,
    seq: u64,
    kind: FrameKind,
    flags: HeaderFlags,
) -> Result<bool> {
    let pkts = split_frame_with_flags(
        FrameSeq(seq),
        kind,
        flags,
        Timestamp((seq as u32) * 16_000),
        Timestamp((seq as u32) * 16_000 + 100),
        seq as u16,
        &[0, 0, 0, 1, 0x65, seq as u8],
        1200,
    );
    let mut presented = false;
    for d in &pkts {
        if ctrl.push_datagram(d, (seq as u32) * 16_000 + 200)? {
            presented = true;
        }
    }
    Ok(presented)
}

#[test]
fn reserved_codec_flags_11_rejected_without_feeding_decoder() {
    let calls = Arc::new(AtomicUsize::new(0));
    let dec = CountingDecoder::new(Arc::clone(&calls));
    let ren = FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer");
    let cfg = PipelineConfig {
        resolution: rc_types::Resolution::new(64, 64),
        async_decode: false,
        ..PipelineConfig::default()
    };
    let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(ren))
        .expect("controller init");

    let reserved_flags = HeaderFlags(HeaderFlags::HEVC | HeaderFlags::CODEC_EXT);
    let err = push_frame_with_flags(&mut ctrl, 1, FrameKind::Idr, reserved_flags)
        .expect_err("预留 11 codec 标志位必须明确报协议错误");
    assert!(
        matches!(err, Error::Protocol { offset: 26, .. }),
        "应指向 flags 字节偏移 26，实际 {err:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0, "预留 11 绝不可喂入解码器");
}

#[test]
fn sync_codec_swap_failure_blocks_old_decoder_and_reports_failure_until_fallback() {
    let old_calls = Arc::new(AtomicUsize::new(0));
    let dec = CountingDecoder::new(Arc::clone(&old_calls));
    let ren = FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer");
    let cfg = PipelineConfig {
        resolution: rc_types::Resolution::new(64, 64),
        prefer_hardware: true,
        async_decode: false,
        codec: rc_encode::Codec::H264,
        ..PipelineConfig::default()
    };
    let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(ren))
        .expect("controller init");
    let swap_attempts = Arc::new(AtomicUsize::new(0));
    let swap_attempts_c = Arc::clone(&swap_attempts);
    ctrl.set_decoder_swap_factory(Arc::new(move |next_cfg| {
        swap_attempts_c.fetch_add(1, Ordering::SeqCst);
        Err(Error::Decoder(format!(
            "codec {} unsupported on this GPU",
            next_cfg.codec.as_str()
        )))
    }));

    // 1) 首帧 H.264 正常上屏。
    let ok = push_frame_with_flags(
        &mut ctrl,
        1,
        FrameKind::Idr,
        HeaderFlags::empty().with_codec(rc_encode::Codec::H264),
    )
    .expect("h264 frame");
    assert!(ok);
    assert_eq!(old_calls.load(Ordering::SeqCst), 1);

    // 2) 对端切到 AV1 但本端创建 AV1 解码器失败：拒喂旧 H.264 解码器、不制造 NeedKeyframe 风暴、稳定上报 CodecDecodeFailure。
    let av1_flags = HeaderFlags::empty().with_codec(rc_encode::Codec::Av1);
    assert!(!push_frame_with_flags(&mut ctrl, 2, FrameKind::Idr, av1_flags).expect("av1 idr"));
    assert!(!push_frame_with_flags(&mut ctrl, 3, FrameKind::P, av1_flags).expect("av1 p"));
    assert_eq!(
        old_calls.load(Ordering::SeqCst),
        1,
        "热切失败后绝不能把 AV1 码流喂给旧 H.264 解码器"
    );
    assert_eq!(
        swap_attempts.load(Ordering::SeqCst),
        1,
        "同一失败 codec 不应每帧重复创建解码器"
    );
    assert!(
        !ctrl.take_keyframe_request(),
        "热切失败熔断期不得触发 NeedKeyframe 风暴"
    );

    let failure = ctrl
        .take_decode_failure()
        .expect("必须向上层产出 CodecDecodeFailure");
    assert_eq!(failure.codec, rc_encode::Codec::Av1);
    assert!(failure.reason.contains("av1"));
    assert!(ctrl.take_decode_failure().is_none(), "单次失败不重复刷屏");

    // 3) 对端降级回 H.264 后无缝恢复解码上屏。
    assert!(push_frame_with_flags(
        &mut ctrl,
        4,
        FrameKind::Idr,
        HeaderFlags::empty().with_codec(rc_encode::Codec::H264),
    )
    .expect("fallback h264 idr"));
    assert_eq!(old_calls.load(Ordering::SeqCst), 2);
    assert_eq!(ctrl.displayed(), 2);

    ctrl.shutdown();
    let sum = ctrl.trace().summary();
    assert_eq!(sum.unfinished, 0);
    assert_eq!(sum.decode_errors, 2);
}

#[test]
fn async_codec_swap_failure_blocks_old_decoder_and_reports_failure() {
    let old_calls = Arc::new(AtomicUsize::new(0));
    let dec = CountingDecoder::new(Arc::clone(&old_calls));
    let ren = FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer");
    let cfg = PipelineConfig {
        resolution: rc_types::Resolution::new(64, 64),
        prefer_hardware: true,
        async_decode: true,
        codec: rc_encode::Codec::H264,
        ..PipelineConfig::default()
    };
    let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(ren))
        .expect("controller init");
    ctrl.set_decoder_swap_factory(Arc::new(|next_cfg| {
        Err(Error::Decoder(format!(
            "async decoder {} unavailable",
            next_cfg.codec.as_str()
        )))
    }));

    push_frame_with_flags(
        &mut ctrl,
        1,
        FrameKind::Idr,
        HeaderFlags::empty().with_codec(rc_encode::Codec::H264),
    )
    .expect("h264 idr");
    let dl = Instant::now() + Duration::from_secs(1);
    while ctrl.displayed() < 1 && Instant::now() < dl {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(ctrl.displayed(), 1);

    let av1_flags = HeaderFlags::empty().with_codec(rc_encode::Codec::Av1);
    push_frame_with_flags(&mut ctrl, 2, FrameKind::Idr, av1_flags).expect("av1 idr");
    push_frame_with_flags(&mut ctrl, 3, FrameKind::P, av1_flags).expect("av1 p");

    let dl2 = Instant::now() + Duration::from_secs(1);
    let mut got_failure = None;
    while Instant::now() < dl2 {
        if let Some(f) = ctrl.take_decode_failure() {
            got_failure = Some(f);
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let failure = got_failure.expect("异步模式也必须稳定产出 CodecDecodeFailure");
    assert_eq!(failure.codec, rc_encode::Codec::Av1);
    assert!(!ctrl.take_keyframe_request());
    assert_eq!(
        old_calls.load(Ordering::SeqCst),
        1,
        "异步模式热切失败同样严禁将 AV1 码流喂给旧解码器"
    );

    ctrl.shutdown();
    let sum = ctrl.trace().summary();
    assert_eq!(sum.unfinished, 0);
}

#[test]
fn async_codec_swap_failure_recovers_after_downgrade_idr_packet_loss() {
    let old_calls = Arc::new(AtomicUsize::new(0));
    let dec = CountingDecoder::new(Arc::clone(&old_calls));
    let ren = FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer");
    let cfg = PipelineConfig {
        resolution: rc_types::Resolution::new(64, 64),
        prefer_hardware: true,
        async_decode: true,
        codec: rc_encode::Codec::H264,
        ..PipelineConfig::default()
    };
    let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(ren))
        .expect("controller init");
    ctrl.set_decoder_swap_factory(Arc::new(|next_cfg| {
        Err(Error::Decoder(format!(
            "async decoder {} unsupported",
            next_cfg.codec.as_str()
        )))
    }));

    // 1) 首帧 H.264 正常上屏。
    let h264_flags = HeaderFlags::empty().with_codec(rc_encode::Codec::H264);
    push_frame_with_flags(&mut ctrl, 1, FrameKind::Idr, h264_flags).expect("h264 idr 1");
    let dl1 = Instant::now() + Duration::from_secs(1);
    while ctrl.displayed() < 1 && Instant::now() < dl1 {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(ctrl.displayed(), 1);

    // 2) 切入 AV1 失败，置位 failed_codec_code = AV1 并抑制关键帧请求。
    let av1_flags = HeaderFlags::empty().with_codec(rc_encode::Codec::Av1);
    push_frame_with_flags(&mut ctrl, 2, FrameKind::Idr, av1_flags).expect("av1 idr");
    let dl2 = Instant::now() + Duration::from_secs(1);
    let mut saw_fail = false;
    while Instant::now() < dl2 {
        if let Some(f) = ctrl.take_decode_failure() {
            assert_eq!(f.codec, rc_encode::Codec::Av1);
            saw_fail = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(saw_fail);
    assert!(!ctrl.take_keyframe_request());

    // 3) 对端降级回 H.264，但首张降级 IDR（2 片）丢失第 2 片，随后 H.264 P 帧到达淘汰残帧触发断链：
    //    主线程必须在收到 H.264 P 帧时立即解除 AV1 对 take_keyframe_request 的抑制，避免死锁黑屏！
    let big_idr_payload = vec![0x65u8; 1500];
    let lost_idr_pkts = split_frame_with_flags(
        FrameSeq(3),
        FrameKind::Idr,
        h264_flags,
        Timestamp(3 * 16_000),
        Timestamp(3 * 16_000 + 100),
        3,
        &big_idr_payload,
        1200,
    );
    assert_eq!(lost_idr_pkts.len(), 2);
    // 仅送达第 0 片，第 1 片模拟 UDP 丢包
    ctrl.push_datagram(&lost_idr_pkts[0], 3 * 16_000 + 200)
        .expect("partial lost idr pkt0");
    // 越过活跃 IDR 乱序宽限（>30ms）后，后续降级 H.264 P 帧抵达，淘汰残帧 seq=3 置 async_chain_broken=true
    let p4 = split_frame_with_flags(
        FrameSeq(4),
        FrameKind::P,
        h264_flags,
        Timestamp(3 * 16_000 + 35_000),
        Timestamp(3 * 16_000 + 35_100),
        4,
        &[0x41u8; 64],
        1200,
    );
    ctrl.push_datagram(&p4[0], 3 * 16_000 + 35_200)
        .expect("downgraded h264 p");
    assert!(
        ctrl.take_keyframe_request(),
        "降级回 H.264 后即便首 IDR 丢包断链，也必须解除抑制并立刻触发关键帧请求"
    );

    // 4) 对端响应关键帧请求补发新 H.264 IDR -> 成功解码上屏。
    push_frame_with_flags(&mut ctrl, 5, FrameKind::Idr, h264_flags).expect("recovery h264 idr");
    let dl3 = Instant::now() + Duration::from_secs(1);
    while ctrl.displayed() < 2 && Instant::now() < dl3 {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(ctrl.displayed(), 2, "补发 H.264 IDR 后必须恢复出画");

    ctrl.shutdown();
    let sum = ctrl.trace().summary();
    assert_eq!(sum.unfinished, 0);
}

#[test]
fn controller_new_fake_fallback_disables_strict_hw_swap_on_codec_change() {
    let cfg = PipelineConfig {
        resolution: rc_types::Resolution::new(64, 64),
        prefer_hardware: true,
        async_decode: false,
        codec: rc_encode::Codec::H264,
        ..PipelineConfig::default()
    };
    let mut ctrl = ControllerPipeline::new(cfg).expect("fake fallback init");
    assert!(
        !ctrl.config().prefer_hardware,
        "降级到 FakeDecoder 时必须关闭 prefer_hardware 防止热切误调硬件工厂"
    );
    assert!(push_frame_with_flags(
        &mut ctrl,
        1,
        FrameKind::Idr,
        HeaderFlags::empty().with_codec(rc_encode::Codec::Av1),
    )
    .expect("fake decoder accepts av1 synthetic frame"));
    assert!(ctrl.take_decode_failure().is_none());
    ctrl.shutdown();
}

#[test]
fn reordered_adjacent_frame_packets_do_not_kill_previous_partial() {
    let dec =
        rc_decode::FakeDecoder::new(rc_decode::FakeDecoderConfig::default()).expect("fake dec");
    let ren = FakeRenderer::new(FakeRendererConfig::default()).expect("fake ren");
    let cfg = PipelineConfig {
        resolution: rc_types::Resolution::new(64, 64),
        prefer_hardware: false,
        async_decode: true,
        codec: rc_encode::Codec::H264,
        ..PipelineConfig::default()
    };
    let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(ren))
        .expect("controller init");
    let flags = HeaderFlags::empty().with_codec(rc_encode::Codec::H264);

    // 先构造完整的 IDR 帧 #1（2 片），#2（2 片），#3（1 片）。
    let p1 = split_frame_with_flags(
        FrameSeq(1),
        FrameKind::Idr,
        flags,
        Timestamp(16_000),
        Timestamp(16_100),
        1,
        &vec![0x65u8; 1500],
        1200,
    );
    let p2 = split_frame_with_flags(
        FrameSeq(2),
        FrameKind::P,
        flags,
        Timestamp(32_000),
        Timestamp(32_100),
        2,
        &vec![0x41u8; 1500],
        1200,
    );
    assert_eq!(p1.len(), 2);
    assert_eq!(p2.len(), 2);

    // 跨帧 UDP 乱序：seq=1 片 0 到达后，seq=2 片 0 抢先到达，再到达 seq=1 片 1。
    ctrl.push_datagram(&p1[0], 16_200).expect("seq1 pkt0");
    ctrl.push_datagram(&p2[0], 32_200).expect("seq2 pkt0");
    ctrl.push_datagram(&p1[1], 32_300).expect("seq1 pkt1");

    let dl1 = Instant::now() + Duration::from_secs(1);
    while ctrl.displayed() < 1 && Instant::now() < dl1 {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        ctrl.displayed(),
        1,
        "跨帧乱序不得杀死前帧重组：seq=1 必须成功上屏"
    );
    assert!(
        !ctrl.take_keyframe_request(),
        "相邻两帧乱序交错不得触发虚假关键帧请求"
    );

    // seq=2 片 1 随后到达 -> seq=2 也必须完整上屏。
    ctrl.push_datagram(&p2[1], 32_400).expect("seq2 pkt1");
    let dl2 = Instant::now() + Duration::from_secs(1);
    while ctrl.displayed() < 2 && Instant::now() < dl2 {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(ctrl.displayed(), 2, "seq=2 也必须成功上屏");
    assert!(!ctrl.take_keyframe_request());

    // 验证第 3 个并发未完成帧仍严格受 MAX_PARTIALS = 2 上限淘汰最旧残帧。
    let p3 = split_frame_with_flags(
        FrameSeq(3),
        FrameKind::P,
        flags,
        Timestamp(48_000),
        Timestamp(48_100),
        3,
        &vec![0x41u8; 1500],
        1200,
    );
    let p4 = split_frame_with_flags(
        FrameSeq(4),
        FrameKind::P,
        flags,
        Timestamp(64_000),
        Timestamp(64_100),
        4,
        &vec![0x41u8; 1500],
        1200,
    );
    let p5 = split_frame_with_flags(
        FrameSeq(5),
        FrameKind::P,
        flags,
        Timestamp(80_000),
        Timestamp(80_100),
        5,
        &vec![0x41u8; 1500],
        1200,
    );
    ctrl.push_datagram(&p3[0], 48_200).expect("seq3 pkt0");
    ctrl.push_datagram(&p4[0], 64_200).expect("seq4 pkt0");
    ctrl.push_datagram(&p5[0], 80_200).expect("seq5 pkt0");
    assert_eq!(
        ctrl.assembler.in_flight_frames(),
        2,
        "并发残帧上限必须严格保持 <= 2"
    );
    assert!(
        ctrl.take_keyframe_request(),
        "超出 MAX_PARTIALS 淘汰最旧残帧后应请求关键帧"
    );

    ctrl.shutdown();
    let sum = ctrl.trace().summary();
    assert_eq!(sum.unfinished, 0);
}

#[test]
fn update_stream_resolution_raises_p_frame_decode_budget_across_2_6m_threshold() {
    let calls = Arc::new(AtomicUsize::new(0));
    let dec = CountingDecoder::new(calls);
    let ren = FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer");
    let cfg = PipelineConfig {
        resolution: rc_types::Resolution::new(1512, 982),
        async_decode: true,
        ..PipelineConfig::default()
    };
    let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(ren))
        .expect("controller init");
    assert_eq!(
        super::codec_swap::frame_decode_budget_us(&ctrl.cfg, FrameKind::P),
        6_000
    );

    ctrl.update_stream_resolution(rc_types::Resolution::new(0, 1964));
    assert_eq!(ctrl.cfg.resolution, rc_types::Resolution::new(1512, 982));

    ctrl.update_stream_resolution(rc_types::Resolution::new(3024, 1964));
    assert_eq!(ctrl.cfg.resolution, rc_types::Resolution::new(3024, 1964));
    assert_eq!(
        super::codec_swap::unpack_resolution(
            ctrl.stream_resolution
                .load(std::sync::atomic::Ordering::Acquire)
        ),
        rc_types::Resolution::new(3024, 1964)
    );
    assert_eq!(
        super::codec_swap::frame_decode_budget_us(&ctrl.cfg, FrameKind::P),
        10_000
    );
    ctrl.shutdown();
}

#[test]
fn single_packet_p_arriving_before_idr_tail_displays_both_frames_without_idr_request() {
    // 审计 P0-1 反例：120 fps 下 2 包 IDR + 1 包 P 帧，仅让单包 P 帧早到 0.1 ms。
    // 修复前：P 帧淘汰 IDR 后自己又缺参考被丢，显示 0 帧并重发 IDR。
    // 修复后：2 帧全部按序解码上屏，零丢帧，不请求 IDR。
    struct RefChainDecoder {
        seen_idr: bool,
    }
    impl Decoder for RefChainDecoder {
        fn decode(
            &mut self,
            _data: &[u8],
            kind: FrameKind,
            deadline_ts: Timestamp,
        ) -> Result<DecodeOutput> {
            if kind == FrameKind::Idr {
                self.seen_idr = true;
            } else if !self.seen_idr {
                return Ok(DecodeOutput::NeedKeyframe);
            }
            Ok(DecodeOutput::Frame(DecodedFrame {
                texture: FrameTexture::Cpu(CpuFrame {
                    width: 4,
                    height: 4,
                    stride: 16,
                    data: vec![0u8; 64],
                    format: PixelFormat::Bgra8,
                }),
                decode_done_ts: deadline_ts,
                width: 4,
                height: 4,
            }))
        }
        fn needs_keyframe(&self) -> bool {
            !self.seen_idr
        }
        fn flush(&mut self) -> Result<()> {
            Ok(())
        }
    }

    let cfg = PipelineConfig {
        async_decode: false,
        ..PipelineConfig::default()
    };
    let dec = RefChainDecoder { seen_idr: false };
    let ren = FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer");
    let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(ren))
        .expect("controller init");

    let idr_pkts = rc_proto::split_frame(
        FrameSeq(1),
        FrameKind::Idr,
        Timestamp(10_000),
        Timestamp(11_000),
        0,
        &vec![0x65u8; 1500],
        1200,
    );
    assert_eq!(idr_pkts.len(), 2);
    let p_pkts = rc_proto::split_frame(
        FrameSeq(2),
        FrameKind::P,
        Timestamp(18_333),
        Timestamp(19_000),
        0,
        &[0x41u8; 200],
        rc_proto::MAX_PAYLOAD,
    );
    assert_eq!(p_pkts.len(), 1);

    // 1) IDR 首包到达
    assert!(!ctrl.push_datagram(&idr_pkts[0], 10_000).unwrap());
    // 2) 单包 P 帧早到 0.1 ms (100 us)
    assert!(!ctrl.push_datagram(&p_pkts[0], 10_100).unwrap());
    // 3) 0.1 ms 后 IDR 尾包到达 -> 同拍按序解码上屏 2 帧！
    assert!(ctrl.push_datagram(&idr_pkts[1], 10_200).unwrap());
    assert_eq!(
        ctrl.displayed(),
        2,
        "轻微 0.1ms 乱序必须让 IDR 与 P 两帧全部上屏"
    );
    assert!(
        !ctrl.take_keyframe_request(),
        "零丢失场景下绝不应额外请求关键帧"
    );
    ctrl.shutdown();
    let sum = ctrl.trace().summary();
    assert_eq!(sum.displayed, 2);
    assert_eq!(sum.lost_in_network, 0);
    assert_eq!(sum.decode_errors, 0);
}

#[test]
fn async_fatal_error_is_not_swallowed_by_take_keyframe_request() {
    // 审计 P0-3 反例：先成功显示 1 帧，再注入致命解码错误，中间调一次 take_keyframe_request()，
    // 下一包 push_datagram 仍必须返回 Err（不得被日常查询吞掉错误后永久 Ok(false) 假死）。
    struct FatalOnSecondFrameDecoder {
        calls: usize,
    }

    impl Decoder for FatalOnSecondFrameDecoder {
        fn decode(
            &mut self,
            _data: &[u8],
            _kind: FrameKind,
            deadline_ts: Timestamp,
        ) -> Result<DecodeOutput> {
            self.calls += 1;
            if self.calls == 1 {
                Ok(DecodeOutput::Frame(DecodedFrame {
                    texture: FrameTexture::Cpu(CpuFrame {
                        width: 4,
                        height: 4,
                        stride: 16,
                        data: vec![0u8; 64],
                        format: PixelFormat::Bgra8,
                    }),
                    decode_done_ts: deadline_ts,
                    width: 4,
                    height: 4,
                }))
            } else {
                Err(Error::Decoder("injected fatal decode error".into()))
            }
        }
        fn needs_keyframe(&self) -> bool {
            self.calls >= 2
        }
        fn flush(&mut self) -> Result<()> {
            Ok(())
        }
    }

    let cfg = PipelineConfig {
        async_decode: true,
        ..PipelineConfig::default()
    };
    let dec = FatalOnSecondFrameDecoder { calls: 0 };
    let ren = FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer");
    let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(ren))
        .expect("controller init");

    let f1 = rc_proto::split_frame(
        FrameSeq(1),
        FrameKind::Idr,
        Timestamp(1_000),
        Timestamp(1_100),
        0,
        &[1u8; 32],
        1200,
    );
    let f2 = rc_proto::split_frame(
        FrameSeq(2),
        FrameKind::Idr,
        Timestamp(2_000),
        Timestamp(2_100),
        0,
        &[2u8; 32],
        1200,
    );
    let f3 = rc_proto::split_frame(
        FrameSeq(3),
        FrameKind::Idr,
        Timestamp(3_000),
        Timestamp(3_100),
        0,
        &[3u8; 32],
        1200,
    );

    ctrl.push_datagram(&f1[0], 1_200).expect("frame 1 ok");
    let dl1 = Instant::now() + Duration::from_secs(1);
    while ctrl.displayed() < 1 && Instant::now() < dl1 {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(ctrl.displayed(), 1);

    // 第 2 帧触发异步工作线程致命退出。
    ctrl.push_datagram(&f2[0], 2_200).expect("frame 2 enqueued");
    let dl2 = Instant::now() + Duration::from_secs(1);
    while !ctrl.has_fatal_error() && Instant::now() < dl2 {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(ctrl.has_fatal_error(), "致命错误必须立即可观测");

    // 日常查询 take_keyframe_request() 与 take_decode_failure() 绝不得吞掉致命错误！
    let _ = ctrl.take_keyframe_request();
    let _ = ctrl.take_decode_failure();
    assert!(ctrl.has_fatal_error(), "查询后致命错误仍须保持锁存");

    // 下一包必须明确报错而非静默返回 Ok(false)！
    let err = ctrl
        .push_datagram(&f3[0], 3_200)
        .expect_err("致命错误绝不能被 take_keyframe_request 吞掉");
    assert!(err.is_fatal(), "expected fatal error, got {err:?}");
    ctrl.shutdown();
}

#[test]
fn controller_tick_unblocks_parked_p_frame_and_tracks_hard_errors_vs_decoded_idr() {
    use rc_capture::{CpuFrame, FrameTexture};
    use rc_decode::{DecodeOutput, DecodedFrame, Decoder};
    use rc_render::{FakeRenderer, FakeRendererConfig};
    use rc_types::PixelFormat;

    struct SelectiveDecoder {
        drop_first_idr: bool,
        seen_good_idr: bool,
    }
    impl Decoder for SelectiveDecoder {
        fn decode(
            &mut self,
            _data: &[u8],
            kind: FrameKind,
            deadline_ts: Timestamp,
        ) -> Result<DecodeOutput> {
            if kind == FrameKind::Idr {
                if self.drop_first_idr {
                    self.drop_first_idr = false;
                    return Ok(DecodeOutput::NeedKeyframe);
                }
                self.seen_good_idr = true;
            } else if !self.seen_good_idr {
                return Ok(DecodeOutput::NeedKeyframe);
            }
            Ok(DecodeOutput::Frame(DecodedFrame {
                texture: FrameTexture::Cpu(CpuFrame {
                    width: 4,
                    height: 4,
                    stride: 16,
                    data: vec![0u8; 64],
                    format: PixelFormat::Bgra8,
                }),
                decode_done_ts: deadline_ts,
                width: 4,
                height: 4,
            }))
        }
        fn needs_keyframe(&self) -> bool {
            !self.seen_good_idr
        }
        fn flush(&mut self) -> Result<()> {
            Ok(())
        }
    }

    let cfg = PipelineConfig {
        async_decode: false,
        ..PipelineConfig::default()
    };
    let dec = SelectiveDecoder {
        drop_first_idr: true,
        seen_good_idr: false,
    };
    let ren = FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer");
    let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(ren))
        .expect("controller init");

    // 1) 首张 IDR 被解码器返回可恢复 NeedKeyframe：不得记为解码成功，也不得计入 hard_decode_errors。
    let idr1 = rc_proto::split_frame(
        FrameSeq(1),
        FrameKind::Idr,
        Timestamp(1_000),
        Timestamp(1_100),
        0,
        &[0x65u8; 64],
        1200,
    );
    assert!(!ctrl.push_datagram(&idr1[0], 1_200).unwrap());
    assert!(ctrl.take_keyframe_request());
    assert!(
        ctrl.drain_decoded_idrs().is_empty(),
        "未解码成功的 IDR 不得触发恢复确认"
    );
    assert_eq!(
        ctrl.hard_decode_errors(),
        0,
        "可恢复 NeedKeyframe 不得计入 hard_decode_errors"
    );

    // 2) 第 2 张 IDR 真正解码成功：必须通过 drain_decoded_idrs 上报。
    let idr2 = rc_proto::split_frame(
        FrameSeq(2),
        FrameKind::Idr,
        Timestamp(2_000),
        Timestamp(2_100),
        0,
        &[0x65u8; 64],
        1200,
    );
    assert!(ctrl.push_datagram(&idr2[0], 2_200).unwrap());
    let decoded_idrs = ctrl.drain_decoded_idrs();
    assert_eq!(decoded_idrs.len(), 1);
    assert_eq!(decoded_idrs[0].0, FrameSeq(2));

    // 3) 断流场景：P(3) 缺尾包，P(4) 早到被暂存；后续没有任何新包，
    //    仅靠会话时钟 tick(now) 越过 8ms 乱序宽限后必须淘汰 P(3) 并自动交付 P(4)。
    let p3 = rc_proto::split_frame(
        FrameSeq(3),
        FrameKind::P,
        Timestamp(10_000),
        Timestamp(10_100),
        0,
        &vec![0x41u8; 1500],
        1200,
    );
    let p4 = rc_proto::split_frame(
        FrameSeq(4),
        FrameKind::P,
        Timestamp(18_333),
        Timestamp(18_400),
        0,
        &[0x41u8; 64],
        1200,
    );
    assert!(!ctrl.push_datagram(&p3[0], 10_200).unwrap());
    assert!(!ctrl.push_datagram(&p4[0], 10_300).unwrap());
    assert_eq!(ctrl.displayed(), 1);

    // 宽限内（20ms）tick 不提前淘汰。
    assert!(!ctrl.tick(30_000).unwrap());
    assert_eq!(ctrl.displayed(), 1);

    // 越过 20ms 乱序宽限（无需任何新数据报到达）：tick 淘汰残帧 P(3) 并交付 P(4)！
    assert!(ctrl.tick(30_500).unwrap());
    assert_eq!(ctrl.displayed(), 2);
}

#[test]
fn update_stream_fps_expands_assembler_concurrency_across_90fps_threshold() {
    use rc_decode::{FakeDecoder, FakeDecoderConfig};
    use rc_render::{FakeRenderer, FakeRendererConfig};

    let cfg = PipelineConfig {
        fps: 60,
        async_decode: false,
        ..PipelineConfig::default()
    };
    let dec = FakeDecoder::new(FakeDecoderConfig::default()).expect("fake decoder");
    let ren = FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer");
    let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(ren))
        .expect("controller init");

    // 中途升至 120fps 后，重组器应能同时容纳 3 帧在途残帧（0 淘汰），避免 120fps 无线乱序误杀。
    ctrl.update_stream_fps(120);
    assert_eq!(ctrl.config().fps, 120);
    for seq in 1u64..=3 {
        let pkts = rc_proto::split_frame(
            FrameSeq(seq),
            FrameKind::P,
            Timestamp(seq as u32 * 8_000),
            Timestamp(seq as u32 * 8_000 + 100),
            0,
            &vec![0x41u8; 1500],
            1200,
        );
        assert!(!ctrl
            .push_datagram(&pkts[0], seq as u32 * 8_000 + 200)
            .unwrap());
    }
    assert_eq!(
        ctrl.diag_snapshot().asm_evict_cap,
        0,
        "120fps 下 3 帧在途不得触发容量淘汰"
    );
    ctrl.shutdown();
}

#[path = "assembly_capacity.rs"]
mod assembly_capacity;
