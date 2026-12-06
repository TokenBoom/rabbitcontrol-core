//! Item 2 集成测试（`rc-session/tests/`）：
//! - Core P1-5：`HostSession::on_disconnected` 与 `handle_reconnect` 清理每窗口
//!   `last_frame_sent_at` / `last_frame_sent_tx_dropped` / `last_idr_sent_at` 状态，
//!   并在重连恢复时按「焦点窗优先 + 每窗 +40ms 错峰」调度窗口 IDR（取代齐发风暴）。

use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rc_capture::{
    CaptureBackend, CapturedFrame, DisplayInfo, FakeBackend, FakeBackendConfig, FakeContent,
    FrameTexture, InvalidationReason,
};
use rc_encode::{EncodedFrame, Encoder, EncoderCaps, EncoderConfig, FakeEncoder};
use rc_input::{InputEvent, InputInjector};
use rc_net::{NetEvent, Transport};
use rc_pipeline::PipelineConfig;
use rc_proto::MediaHeader;
use rc_session::proto::{
    AuthMethod, ControlMessage, Hello, IdrReason, SessionParams, PROTOCOL_VERSION,
};
use rc_session::reconnect::ReconnectRequest;
use rc_session::testkit::{pair, MockTransport};
use rc_session::{HostSession, HostSessionConfig, SessionClock, SessionState, WindowStreamConfig};
use rc_types::{CaptureSeq, CpuFrame, DisplayId, PixelFormat, Resolution, Result, Timestamp};

struct NoopInjector;

impl InputInjector for NoopInjector {
    fn inject(&mut self, _events: &[InputEvent]) -> Result<()> {
        Ok(())
    }
    fn set_screen_size(&mut self, _w: u32, _h: u32) {}
}

struct ContinuousFrameCapture {
    clock: Arc<AtomicU32>,
    res: Resolution,
    seq: u64,
}

impl CaptureBackend for ContinuousFrameCapture {
    fn next_frame(&mut self, _timeout: Duration) -> Result<Option<CapturedFrame>> {
        self.seq += 1;
        if self.seq > 1 {
            std::thread::sleep(Duration::from_millis(3));
        }
        let fill = (self.seq & 0xFF) as u8;
        let cpu = CpuFrame {
            width: self.res.width,
            height: self.res.height,
            format: PixelFormat::Bgra8,
            stride: self.res.width * 4,
            data: vec![fill; (self.res.width * self.res.height * 4) as usize],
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

    fn display_info(&self) -> DisplayInfo {
        DisplayInfo {
            id: DisplayId(0),
            resolution: self.res,
            scale: 1.0,
            hdr: false,
        }
    }

    fn poll_invalidation(&mut self) -> Option<InvalidationReason> {
        None
    }

    fn rebuild(&mut self) -> Result<()> {
        Ok(())
    }
}

struct CountingIdrEncoder {
    inner: FakeEncoder,
    idr_count: Arc<AtomicUsize>,
}

impl CountingIdrEncoder {
    fn new(res: Resolution, idr_count: Arc<AtomicUsize>) -> Self {
        let inner = FakeEncoder::with_tuning(
            EncoderConfig {
                resolution: res,
                fps: 60,
                bitrate_bps: 4_000_000,
                ..EncoderConfig::default()
            },
            0,
            256,
        )
        .expect("fake encoder");
        Self { inner, idr_count }
    }
}

impl Encoder for CountingIdrEncoder {
    fn encode(
        &mut self,
        frame: &CapturedFrame,
        force_idr: bool,
        deadline_ts: Timestamp,
    ) -> Result<EncodedFrame> {
        let out = self.inner.encode(frame, force_idr, deadline_ts)?;
        if out.is_keyframe {
            self.idr_count.fetch_add(1, Ordering::AcqRel);
        }
        Ok(out)
    }

    fn set_bitrate(&mut self, bps: u32) -> Result<()> {
        self.inner.set_bitrate(bps)
    }

    fn request_idr(&mut self) {
        self.inner.request_idr();
    }

    fn flush(&mut self) -> Result<Vec<EncodedFrame>> {
        self.inner.flush()
    }

    fn capabilities(&self) -> EncoderCaps {
        self.inner.capabilities()
    }
}

fn make_streaming_host(clock_us: Arc<AtomicU32>) -> (HostSession, MockTransport) {
    let clock: SessionClock = {
        let c = Arc::clone(&clock_us);
        Arc::new(move || c.load(Ordering::Relaxed))
    };
    let (host_t, mut client_t) = pair();
    let res = Resolution::new(128, 128);
    let caps = SessionParams {
        width: 1920,
        height: 1080,
        fps: 60,
        bitrate_bps: 12_000_000,
    };
    let mut cfg = HostSessionConfig::new(
        "127.0.0.1:9911".parse().unwrap(),
        caps,
        Box::new(NoopInjector),
    );
    cfg.pipeline = PipelineConfig {
        resolution: res,
        fps: 60,
        bitrate_bps: 12_000_000,
        prefer_hardware: false,
        ..PipelineConfig::default()
    };
    cfg.handshake_timeout = Duration::from_millis(200);
    cfg.pace_capture = false;

    let cap = Box::new(
        FakeBackend::new(FakeBackendConfig {
            display: DisplayInfo {
                id: DisplayId(0),
                resolution: res,
                scale: 1.0,
                hdr: false,
            },
            fps: 60,
            content: FakeContent::Static,
            dirty_rect: None,
        })
        .expect("fake cap"),
    );
    let enc = Box::new(
        FakeEncoder::with_tuning(
            EncoderConfig {
                resolution: res,
                fps: 60,
                bitrate_bps: 4_000_000,
                ..EncoderConfig::default()
            },
            0,
            256,
        )
        .expect("fake enc"),
    );

    let mut hello_buf = Vec::new();
    ControlMessage::Hello(Hello {
        version: PROTOCOL_VERSION,
        session_id: 0,
        requested: caps,
        auth_method: AuthMethod::None,
        auth_payload: Vec::new(),
    })
    .encode(&mut hello_buf);
    client_t.send_reliable(&hello_buf).expect("send hello");

    let mut host =
        HostSession::with_parts(cfg, Box::new(host_t), cap, enc, clock).expect("with_parts");
    host.handshake().expect("handshake");
    let _ = client_t.poll(Duration::ZERO);
    host.pause_media();
    (host, client_t)
}

fn drain_idr_streams(client_t: &mut MockTransport) -> Vec<u8> {
    let mut idr_sids = Vec::new();
    for ev in client_t.poll(Duration::ZERO).unwrap_or_default() {
        if let NetEvent::Datagram(d) = ev {
            if let Ok(hdr) = MediaHeader::parse(&d) {
                if hdr.is_idr() && !idr_sids.contains(&hdr.stream_id()) {
                    idr_sids.push(hdr.stream_id());
                }
            }
        }
    }
    idr_sids
}

#[test]
fn host_reconnect_clears_window_frame_state_and_staggers_idrs_focused_first() {
    let clock_us = Arc::new(AtomicU32::new(100_000));
    let (mut host, mut client_t1) = make_streaming_host(Arc::clone(&clock_us));
    let res = Resolution::new(64, 64);

    let idr_cnt_1 = Arc::new(AtomicUsize::new(0));
    let idr_cnt_2 = Arc::new(AtomicUsize::new(0));
    let idr_cnt_3 = Arc::new(AtomicUsize::new(0));

    let _sid1 = host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(1001, res),
            Box::new(ContinuousFrameCapture {
                clock: Arc::clone(&clock_us),
                res,
                seq: 0,
            }),
            Box::new(CountingIdrEncoder::new(res, Arc::clone(&idr_cnt_1))),
        )
        .expect("open win 1");
    let sid2 = host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(1002, res),
            Box::new(ContinuousFrameCapture {
                clock: Arc::clone(&clock_us),
                res,
                seq: 0,
            }),
            Box::new(CountingIdrEncoder::new(res, Arc::clone(&idr_cnt_2))),
        )
        .expect("open win 2");
    let sid3 = host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(1003, res),
            Box::new(ContinuousFrameCapture {
                clock: Arc::clone(&clock_us),
                res,
                seq: 0,
            }),
            Box::new(CountingIdrEncoder::new(res, Arc::clone(&idr_cnt_3))),
        )
        .expect("open win 3");

    // 设 sid2 为焦点窗，确保重连后 sid2 最先立即发 IDR，随后 sid1 (+40ms)、sid3 (+80ms)。
    host.set_window_focus(sid2);

    // 驱动初始帧发出，使三路窗口均记录 last_frame_sent_at / last_idr_sent_at。
    let warmup_deadline = Instant::now() + Duration::from_secs(2);
    while (idr_cnt_1.load(Ordering::Acquire) == 0
        || idr_cnt_2.load(Ordering::Acquire) == 0
        || idr_cnt_3.load(Ordering::Acquire) == 0)
        && Instant::now() < warmup_deadline
    {
        host.tick(Duration::from_millis(2)).expect("warmup tick");
        let _ = drain_idr_streams(&mut client_t1);
    }
    assert!(idr_cnt_1.load(Ordering::Acquire) >= 1);
    assert!(idr_cnt_2.load(Ordering::Acquire) >= 1);
    assert!(idr_cnt_3.load(Ordering::Acquire) >= 1);

    let session_id = host.session_id().expect("session_id");

    // 推进时钟 600ms 后断连：若未清理旧 last_frame_sent_at，重连后立即收到 WatchdogStall 会被误判静屏抑制。
    clock_us.store(700_000, Ordering::Relaxed);
    host.on_disconnected(700_000);
    assert_eq!(host.state(), SessionState::Detached);

    // 注入新传输并重连恢复（Resumed）。
    let (host_t2, mut client_t2) = pair();
    host.offer_transport(Box::new(host_t2))
        .expect("offer transport");
    let before_1 = idr_cnt_1.load(Ordering::Acquire);
    let before_2 = idr_cnt_2.load(Ordering::Acquire);
    let before_3 = idr_cnt_3.load(Ordering::Acquire);

    clock_us.store(710_000, Ordering::Relaxed);
    let welcome = host
        .handle_reconnect(
            &ReconnectRequest {
                session_id,
                resume: true,
            },
            710_000,
        )
        .expect("handle_reconnect");
    assert!(welcome.host_flags.resume_accepted());
    assert_eq!(host.state(), SessionState::Streaming);

    // 1) 在 +0ms（710_000）仅焦点窗 sid2 触发 IDR，sid1 / sid3 必须按 +40ms / +80ms 错峰，不得齐发。
    let t0_deadline = Instant::now() + Duration::from_secs(1);
    while idr_cnt_2.load(Ordering::Acquire) == before_2 && Instant::now() < t0_deadline {
        host.tick(Duration::from_millis(2)).expect("t0 tick");
        let _ = drain_idr_streams(&mut client_t2);
    }
    assert!(
        idr_cnt_2.load(Ordering::Acquire) > before_2,
        "焦点窗 sid2 必须在重连瞬间（+0ms）立即发出 IDR"
    );
    assert_eq!(
        idr_cnt_1.load(Ordering::Acquire),
        before_1,
        "非焦点窗 sid1 在 +0ms 不得与焦点窗齐发 IDR"
    );
    assert_eq!(
        idr_cnt_3.load(Ordering::Acquire),
        before_3,
        "非焦点窗 sid3 在 +0ms 不得与焦点窗齐发 IDR"
    );

    // 2) 推进至 +40ms（750_000）：sid1 触发 IDR，sid3 仍等待 +80ms。
    clock_us.store(750_000, Ordering::Relaxed);
    let t40_deadline = Instant::now() + Duration::from_secs(1);
    while idr_cnt_1.load(Ordering::Acquire) == before_1 && Instant::now() < t40_deadline {
        host.tick(Duration::from_millis(2)).expect("t40 tick");
        let _ = drain_idr_streams(&mut client_t2);
    }
    assert!(
        idr_cnt_1.load(Ordering::Acquire) > before_1,
        "sid1 必须在 +40ms 错峰点触发 IDR"
    );
    assert_eq!(
        idr_cnt_3.load(Ordering::Acquire),
        before_3,
        "sid3 在 +40ms 尚未到达 +80ms 错峰点，不得提前发 IDR"
    );

    // 3) 验证重连前已清理 last_frame_sent_at：对尚未在重连后发帧的 sid3 立即发 WatchdogStall
    //    不得被旧时间戳静屏误抑制（必须返回 None 并转发真实 IDR 请求）。
    assert!(
        host.request_window_idr(sid3, IdrReason::WatchdogStall as u8)
            .is_none(),
        "重连后已清空旧 last_frame_sent_at，WatchdogStall 不得被断连前的陈旧时间戳误抑制"
    );

    // 4) 推进至 +80ms（790_000）：sid3 正常触发并产出 IDR。
    clock_us.store(790_000, Ordering::Relaxed);
    let t80_deadline = Instant::now() + Duration::from_secs(1);
    while idr_cnt_3.load(Ordering::Acquire) == before_3 && Instant::now() < t80_deadline {
        host.tick(Duration::from_millis(2)).expect("t80 tick");
        let _ = drain_idr_streams(&mut client_t2);
    }
    assert!(
        idr_cnt_3.load(Ordering::Acquire) > before_3,
        "sid3 必须在 +80ms 触发 IDR"
    );

    host.close_all_window_streams();
}
