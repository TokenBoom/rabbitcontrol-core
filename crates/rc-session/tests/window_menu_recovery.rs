//! 单应用窗口右键菜单首帧恢复与流暂停门控回归测试（Item 1：`rc-session`）。

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rc_capture::{CaptureBackend, CapturedFrame, DisplayInfo, FrameTexture};
use rc_decode::{FakeDecoder, FakeDecoderConfig};
use rc_encode::{EncoderConfig, FakeEncoder};
use rc_input::{InputCapture, InputEvent, InputInjector};
use rc_pipeline::PipelineConfig;
use rc_render::{FakeRenderer, FakeRendererConfig};
use rc_session::proto::{
    AuthMethod, ControlMessage, Hello, IdrReason, SessionParams, PROTOCOL_VERSION,
};
use rc_session::{
    pair, ClientSession, ClientSessionConfig, HostSession, HostSessionConfig, SessionClock,
    WindowStreamConfig,
};
use rc_types::{CaptureSeq, CpuFrame, DisplayId, PixelFormat, Resolution, Result, Timestamp};

struct NoopInjector;
impl InputInjector for NoopInjector {
    fn inject(&mut self, _events: &[InputEvent]) -> Result<()> {
        Ok(())
    }
    fn set_screen_size(&mut self, _w: u32, _h: u32) {}
}

struct NoopInputCapture;
impl InputCapture for NoopInputCapture {
    fn next_events(&mut self, _timeout: Duration) -> Result<Vec<InputEvent>> {
        Ok(Vec::new())
    }
}

struct CountingCapture {
    frames_left: usize,
    seq: u64,
    clock: Arc<AtomicU32>,
    resolution: Resolution,
}

impl CaptureBackend for CountingCapture {
    fn next_frame(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>> {
        if self.frames_left == 0 {
            if !timeout.is_zero() {
                std::thread::sleep(timeout.min(Duration::from_millis(2)));
            }
            return Ok(None);
        }
        self.frames_left -= 1;
        self.seq += 1;
        let cpu = CpuFrame {
            width: self.resolution.width,
            height: self.resolution.height,
            format: PixelFormat::Bgra8,
            stride: self.resolution.width * 4,
            data: vec![0x7f; (self.resolution.width * self.resolution.height * 4) as usize],
        };
        Ok(Some(CapturedFrame {
            seq: CaptureSeq(self.seq),
            timestamp: Timestamp(self.clock.load(Ordering::Relaxed)),
            texture: FrameTexture::Cpu(cpu),
            dirty: None,
            is_repeat: false,
            resource_guard: None,
        }))
    }
    fn poll_invalidation(&mut self) -> Option<rc_capture::InvalidationReason> {
        None
    }
    fn rebuild(&mut self) -> Result<()> {
        Ok(())
    }
    fn display_info(&self) -> DisplayInfo {
        DisplayInfo {
            id: DisplayId(0),
            resolution: self.resolution,
            scale: 1.0,
            hdr: false,
        }
    }
}

fn test_params() -> SessionParams {
    SessionParams {
        width: 128,
        height: 128,
        fps: 60,
        bitrate_bps: 10_000_000,
    }
}

fn test_pcfg() -> PipelineConfig {
    PipelineConfig {
        resolution: Resolution::new(128, 128),
        fps: 60,
        bitrate_bps: 10_000_000,
        prefer_hardware: false,
        target_latency_us: 22_000,
        trace_capacity: 256,
        max_packet_payload: 512,
        ..PipelineConfig::default()
    }
}

fn make_fake_encoder(res: Resolution) -> Box<dyn rc_encode::Encoder> {
    Box::new(
        FakeEncoder::with_tuning(
            EncoderConfig {
                resolution: res,
                fps: 60,
                bitrate_bps: 4_000_000,
                ..EncoderConfig::default()
            },
            200,
            256,
        )
        .expect("fake encoder"),
    )
}

fn build_pair(initial_clock: u32) -> (HostSession, ClientSession, Arc<AtomicU32>) {
    let (mut host_mock, client_mock) = pair();
    host_mock.deliver_reliable(&ControlMessage::Hello(Hello {
        version: PROTOCOL_VERSION,
        session_id: 9901,
        requested: test_params(),
        auth_method: AuthMethod::None,
        auth_payload: vec![],
    }));

    let clock = Arc::new(AtomicU32::new(initial_clock));
    let clock_fn: SessionClock = {
        let c = Arc::clone(&clock);
        Arc::new(move || c.load(Ordering::Relaxed))
    };

    let res = Resolution::new(128, 128);
    let mut hcfg = HostSessionConfig::new(
        "127.0.0.1:9901".parse().unwrap(),
        test_params(),
        Box::new(NoopInjector),
    );
    hcfg.pipeline = test_pcfg();
    hcfg.handshake_timeout = Duration::from_millis(200);
    hcfg.pace_capture = false;

    let mut host = HostSession::with_parts(
        hcfg,
        Box::new(host_mock),
        Box::new(CountingCapture {
            frames_left: 0,
            seq: 0,
            clock: Arc::clone(&clock),
            resolution: res,
        }),
        make_fake_encoder(res),
        Arc::clone(&clock_fn),
    )
    .expect("host with_parts");
    host.handshake().expect("host handshake");

    let mut ccfg = ClientSessionConfig::new(
        "127.0.0.1:9901".parse().unwrap(),
        test_params(),
        9901,
        Box::new(NoopInputCapture),
    );
    ccfg.pipeline = test_pcfg();
    ccfg.handshake_timeout = Duration::from_millis(200);
    ccfg.input_window = Duration::ZERO;

    let mut client = ClientSession::with_parts(
        ccfg,
        Box::new(client_mock),
        Box::new(FakeDecoder::new(FakeDecoderConfig::default()).expect("fake decoder")),
        Box::new(FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer")),
        clock_fn,
    )
    .expect("client with_parts");
    client.handshake().expect("client handshake");
    host.pause_media();
    client.set_media_paused(true);
    (host, client, clock)
}

#[test]
fn missing_first_idr_watchdog_uses_decoder_need_keyframe_and_bypasses_host_static_suppress() {
    let (mut host, mut client, clock) = build_pair(10_000);
    let res = Resolution::new(128, 128);
    let sid = host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(701, res),
            Box::new(CountingCapture {
                frames_left: 1,
                seq: 0,
                clock: Arc::clone(&clock),
                resolution: res,
            }),
            make_fake_encoder(res),
        )
        .expect("open window stream");

    // 1) Host 发出菜单唯一首帧（t = 10ms），Client 尚未注册该流。
    let mut sent = 0usize;
    let dl1 = Instant::now() + Duration::from_secs(3);
    while sent == 0 && Instant::now() < dl1 {
        sent += host.tick(Duration::from_millis(2)).unwrap().datagrams_sent;
        if sent == 0 {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    assert!(sent > 0, "Host 必须在 3s 内发出菜单首帧");
    client
        .tick(Duration::from_millis(2), Instant::now())
        .unwrap();
    client.register_window_stream(sid).unwrap();
    assert!(client.take_pending_window_idr_requests().is_empty());

    // 2) 推进 > 500ms（同时超过被控端 450ms WatchdogStall 静帧抑制线）
    clock.store(600_000, Ordering::Relaxed);
    client
        .tick(Duration::from_millis(2), Instant::now())
        .unwrap();
    let reqs = client.take_pending_window_idr_requests();
    assert_eq!(
        reqs,
        vec![(sid, IdrReason::DecoderNeedKeyframe as u8)],
        "未收首帧时看门狗必须发送 DecoderNeedKeyframe(0) 而非 WatchdogStall(1)"
    );

    // 3) 校验被控端不会以静帧规则抑制该 reason=0 请求（返回 None 表示放行请求新 IDR）。
    let suppressed_ack = host.request_window_idr(sid, reqs[0].1);
    assert!(
        suppressed_ack.is_none(),
        "被控端绝不可因 450ms 静帧抑制规则掐死未收首帧的 DecoderNeedKeyframe(0)"
    );
}

#[test]
fn paused_window_stream_gates_both_watchdog_and_idr_poll() {
    let (_host, mut client, clock) = build_pair(10_000);
    let sid = 3u8;
    client.ensure_window_stream(sid).unwrap();
    // 挂起一个待发 IDR 后立刻置为 paused（模拟最小化窗口）
    client.request_window_idr(sid, IdrReason::DecoderNeedKeyframe as u8);
    client.set_window_stream_paused(sid, true);

    // 推进 1.5s，paused 期间既不触发看门狗也不允许 idr.poll 吐出挂起请求
    clock.store(1_510_000, Ordering::Relaxed);
    client
        .tick(Duration::from_millis(2), Instant::now())
        .unwrap();
    assert!(
        client.take_pending_window_idr_requests().is_empty(),
        "paused 期间必须同时门控看门狗与 idr.poll，杜绝最小化窗口 IDR 风暴"
    );

    // 恢复为 Normal 后，既有挂起 IDR 正常发出
    client.set_window_stream_paused(sid, false);
    client
        .tick(Duration::from_millis(2), Instant::now())
        .unwrap();
    let resumed_reqs = client.take_pending_window_idr_requests();
    assert_eq!(
        resumed_reqs,
        vec![(sid, IdrReason::DecoderNeedKeyframe as u8)]
    );
}

#[test]
fn early_udp_before_ensure_triggers_immediate_idr_while_recent_close_tail_does_not() {
    // 故意在 u32 回绕边缘测试 wrapping_sub 安全性
    let start = u32::MAX - 100_000;
    let (mut host, mut client, clock) = build_pair(start);
    let res = Resolution::new(128, 128);
    let sid = host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(702, res),
            Box::new(CountingCapture {
                frames_left: 2,
                seq: 0,
                clock: Arc::clone(&clock),
                resolution: res,
            }),
            make_fake_encoder(res),
        )
        .expect("open window stream");

    // 1) Host 发出首帧，Client 尚未 ensure_window_stream -> 丢弃并记录早到时刻
    let mut sent1 = 0usize;
    let dl1 = Instant::now() + Duration::from_secs(3);
    while sent1 == 0 && Instant::now() < dl1 {
        sent1 += host.tick(Duration::from_millis(2)).unwrap().datagrams_sent;
        if sent1 == 0 {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    assert!(sent1 > 0, "Host 必须在 3s 内发出早到首帧");
    client
        .tick(Duration::from_millis(2), Instant::now())
        .unwrap();

    // 跨过 u32::MAX 回绕 150ms 后才收到 WindowTopologyUpdate 调用 ensure_window_stream
    clock.store(start.wrapping_add(150_000), Ordering::Relaxed);
    assert!(client.ensure_window_stream(sid).unwrap());
    client
        .tick(Duration::from_millis(2), Instant::now())
        .unwrap();
    let reqs = client.take_pending_window_idr_requests();
    assert_eq!(
        reqs,
        vec![(sid, IdrReason::DecoderNeedKeyframe as u8)],
        "UDP 抢跑拓扑时 ensure_window_stream 必须 1-RTT 立即请求 DecoderNeedKeyframe"
    );

    // 2) 注销流后 100ms 内到达的刚关流在途尾包，不应在随后重开同 sid 时误触发即时 IDR
    assert!(client.unregister_window_stream(sid));
    clock.store(start.wrapping_add(250_000), Ordering::Relaxed);
    host.request_window_idr(sid, 0);
    let mut sent2 = 0usize;
    let dl2 = Instant::now() + Duration::from_secs(3);
    while sent2 == 0 && Instant::now() < dl2 {
        sent2 += host.tick(Duration::from_millis(2)).unwrap().datagrams_sent;
        if sent2 == 0 {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    assert!(sent2 > 0, "Host 必须在 3s 内发出关流尾包");
    client
        .tick(Duration::from_millis(2), Instant::now())
        .unwrap();
    assert!(client.ensure_window_stream(sid).unwrap());
    client
        .tick(Duration::from_millis(2), Instant::now())
        .unwrap();
    assert!(
        client.take_pending_window_idr_requests().is_empty(),
        "刚关流 250ms 保护窗内的尾包绝不可误判为新流早到包"
    );
}

#[test]
fn unregistered_drop_map_caps_at_32_and_evicts_oldest_across_u32_wraparound() {
    use rc_net::Transport;

    let (mut host_mock, mut client_mock) = pair();
    client_mock.deliver_reliable(&ControlMessage::Welcome(rc_session::proto::Welcome {
        session_id: 9902,
        granted: test_params(),
        host_flags: rc_session::proto::HostFlags(0),
        auth_status: rc_session::proto::AuthStatus::Ok,
    }));
    let clock = Arc::new(AtomicU32::new(u32::MAX - 40_000));
    let clock_fn: SessionClock = {
        let c = Arc::clone(&clock);
        Arc::new(move || c.load(Ordering::Relaxed))
    };
    let mut ccfg = ClientSessionConfig::new(
        "127.0.0.1:9901".parse().unwrap(),
        test_params(),
        9902,
        Box::new(NoopInputCapture),
    );
    ccfg.pipeline = test_pcfg();
    ccfg.handshake_timeout = Duration::from_millis(200);
    ccfg.input_window = Duration::ZERO;
    let mut client = ClientSession::with_parts(
        ccfg,
        Box::new(client_mock),
        Box::new(FakeDecoder::new(FakeDecoderConfig::default()).expect("fake decoder")),
        Box::new(FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer")),
        clock_fn,
    )
    .expect("client with_parts");

    // 构造可被 `rc_proto::peek_stream_id` 识别为窗口流的最小媒体数据报
    let make_win_dgram = |sid: u8| -> Vec<u8> {
        let mut buf = vec![0u8; rc_proto::HEADER_LEN];
        buf[0..4].copy_from_slice(&rc_proto::MAGIC.to_le_bytes());
        buf[27] = sid;
        buf
    };

    client.handshake().expect("client handshake");
    client.set_media_paused(true);

    // 1) t = u32::MAX - 40_000: 插入最旧条目 sid = 1
    host_mock.send_datagram(&make_win_dgram(1)).unwrap();
    client
        .tick(Duration::from_millis(2), Instant::now())
        .unwrap();

    // 2) t = u32::MAX - 20_000: 插入 30 条较新条目 sid = 2..=31（共计 31 条）
    clock.store(u32::MAX - 20_000, Ordering::Relaxed);
    for sid in 2..=31u8 {
        host_mock.send_datagram(&make_win_dgram(sid)).unwrap();
    }
    client
        .tick(Duration::from_millis(2), Instant::now())
        .unwrap();

    // 3) 跨过 u32::MAX 回绕到 t = 10_000: 插入 sid = 32（满 32 条，原始 u32 值最小但是最新！）
    clock.store(10_000, Ordering::Relaxed);
    host_mock.send_datagram(&make_win_dgram(32)).unwrap();
    client
        .tick(Duration::from_millis(2), Instant::now())
        .unwrap();

    // 4) t = 20_000: 插入第 33 条 sid = 33 -> 必须按 `wrapping_sub` 淘汰真正最旧的 sid = 1，
    //    绝不可按原始数值 `min_by_key` 误淘汰回绕后的新条目 sid = 32！
    clock.store(20_000, Ordering::Relaxed);
    host_mock.send_datagram(&make_win_dgram(33)).unwrap();
    client
        .tick(Duration::from_millis(2), Instant::now())
        .unwrap();

    // 验证 sid = 1 已被淘汰（ensure_window_stream 不触发即时 IDR）
    assert!(client.ensure_window_stream(1).unwrap());
    client
        .tick(Duration::from_millis(2), Instant::now())
        .unwrap();
    assert!(
        client.take_pending_window_idr_requests().is_empty(),
        "跨越 u32::MAX 回绕超 32 上限时，最旧条目 sid=1 必须被正确淘汰"
    );

    // 验证回绕后的新条目 sid = 32 仍完整保留（ensure_window_stream 立即触发 DecoderNeedKeyframe）
    assert!(client.ensure_window_stream(32).unwrap());
    client
        .tick(Duration::from_millis(2), Instant::now())
        .unwrap();
    assert_eq!(
        client.take_pending_window_idr_requests(),
        vec![(32, IdrReason::DecoderNeedKeyframe as u8)],
        "回绕后最新条目 sid=32（原始数值更小）绝不可被误淘汰"
    );
}
