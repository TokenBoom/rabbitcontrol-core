//! R2.1 回归：Host 静屏抑制（`sup=1`）精准撤销仅由 `WatchdogStall` 挂起的 IDR 请求，
//! 覆盖桌面流（`<450ms → >=450ms`、`tx_dropped` 翻转、`idr_draining_in_pacer` 暂存放行、
//! 强制恢复保护）与窗口流对称安全护栏。

use super::*;
use rc_capture::{CaptureBackend, CapturedFrame, DisplayInfo, FrameTexture, InvalidationReason};
use rc_encode::{BitstreamFormat, Codec, EncodedFrame, Encoder, EncoderCaps};
use rc_types::{CaptureSeq, CpuFrame, DisplayId, FrameKind, PixelFormat, Resolution, Timestamp};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;

struct StepCap {
    rx: Receiver<u32>,
    seq: u64,
}

impl CaptureBackend for StepCap {
    fn next_frame(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>> {
        match self.rx.recv_timeout(timeout) {
            Ok(ts) => {
                self.seq += 1;
                Ok(Some(CapturedFrame {
                    texture: FrameTexture::Cpu(CpuFrame {
                        width: 4,
                        height: 4,
                        format: PixelFormat::Bgra8,
                        stride: 16,
                        data: vec![self.seq as u8; 64],
                    }),
                    timestamp: Timestamp(ts),
                    dirty: None,
                    seq: CaptureSeq(self.seq),
                    is_repeat: false,
                    resource_guard: None,
                }))
            }
            Err(_) => Ok(None),
        }
    }

    fn poll_invalidation(&mut self) -> Option<InvalidationReason> {
        None
    }

    fn rebuild(&mut self) -> Result<()> {
        Ok(())
    }

    fn display_info(&self) -> DisplayInfo {
        DisplayInfo {
            id: DisplayId(0),
            resolution: Resolution::new(64, 64),
            scale: 1.0,
            hdr: false,
        }
    }
}

struct CountingEnc {
    passthrough: bool,
    idr_encoded: Arc<AtomicUsize>,
    p_encoded: Arc<AtomicUsize>,
}

impl Encoder for CountingEnc {
    fn is_pre_encoded_passthrough(&self) -> bool {
        self.passthrough
    }

    fn encode(
        &mut self,
        frame: &CapturedFrame,
        force_idr: bool,
        _deadline_ts: Timestamp,
    ) -> Result<EncodedFrame> {
        let is_idr = force_idr || frame.seq.0 == 1;
        if is_idr {
            self.idr_encoded.fetch_add(1, Ordering::SeqCst);
        } else {
            self.p_encoded.fetch_add(1, Ordering::SeqCst);
        }
        Ok(EncodedFrame {
            data: vec![0, 0, 0, 1, if is_idr { 0x65 } else { 0x41 }, 0x33],
            kind: if is_idr { FrameKind::Idr } else { FrameKind::P },
            is_keyframe: is_idr,
            encode_done_ts: frame.timestamp,
        })
    }

    fn capabilities(&self) -> EncoderCaps {
        EncoderCaps {
            codec: Codec::H264,
            hardware: false,
            max_resolution: Resolution::new(1920, 1080),
            bitstream_format: BitstreamFormat::AnnexB,
            profiles: &[66],
        }
    }

    fn set_bitrate(&mut self, _bps: u32) -> Result<()> {
        Ok(())
    }

    fn request_idr(&mut self) {}

    fn flush(&mut self) -> Result<Vec<EncodedFrame>> {
        Ok(Vec::new())
    }
}

struct ControllableTransport {
    inner: MockTransport,
    inbox: Arc<Mutex<VecDeque<NetEvent>>>,
    reliable_out: Arc<Mutex<Vec<Vec<u8>>>>,
    tx_dropped: Arc<AtomicU64>,
    queued_idr_bytes: Arc<AtomicUsize>,
}

impl Transport for ControllableTransport {
    fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
        self.inner.send_datagram(data)
    }

    fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
        self.reliable_out
            .lock()
            .expect("reliable_out")
            .push(data.to_vec());
        self.inner.send_reliable(data)
    }

    fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
        self.inner.send_reliable_urgent(data)
    }

    fn poll(&mut self, timeout: Duration) -> Result<Vec<NetEvent>> {
        let mut evs = self.inner.poll(timeout)?;
        evs.extend(self.inbox.lock().expect("inbox").drain(..));
        Ok(evs)
    }

    fn stats(&self) -> rc_net::NetStats {
        self.inner.stats()
    }

    fn tx_dropped_datagrams(&self) -> u64 {
        self.tx_dropped.load(Ordering::Acquire)
    }

    fn tx_queued_idr_bytes(&self) -> usize {
        self.queued_idr_bytes.load(Ordering::Acquire)
    }

    fn tx_queued_idr_bytes_for_stream(&self, _stream_id: u8) -> usize {
        self.queued_idr_bytes.load(Ordering::Acquire)
    }
}

fn push_idr_req(inbox: &Arc<Mutex<VecDeque<NetEvent>>>, reason: proto::IdrReason) {
    let mut buf = Vec::new();
    ControlMessage::IdrRequest { reason }.encode(&mut buf);
    inbox
        .lock()
        .expect("inbox")
        .push_back(NetEvent::Reliable(buf));
}

fn wait_until(mut cond: impl FnMut() -> bool, msg: &str) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for: {msg}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn desktop_sup_cancels_watchdog_only_idr_across_450ms_tx_drop_and_deferred_paths() {
    let (tx, rx) = mpsc::channel();
    let idr_encoded = Arc::new(AtomicUsize::new(0));
    let p_encoded = Arc::new(AtomicUsize::new(0));
    let inbox = Arc::new(Mutex::new(VecDeque::new()));
    let reliable_out = Arc::new(Mutex::new(Vec::new()));
    let tx_dropped = Arc::new(AtomicU64::new(0));
    let queued_idr_bytes = Arc::new(AtomicUsize::new(0));
    let clock_us = Arc::new(AtomicU64::new(10_000));
    let clock_c = Arc::clone(&clock_us);
    let clock: SessionClock = Arc::new(move || clock_c.load(Ordering::Acquire) as u32);

    let (inj, _) = RecordingInjector::new();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));

    let transport = ControllableTransport {
        inner: mock,
        inbox: Arc::clone(&inbox),
        reliable_out: Arc::clone(&reliable_out),
        tx_dropped: Arc::clone(&tx_dropped),
        queued_idr_bytes: Arc::clone(&queued_idr_bytes),
    };
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(transport),
        Box::new(StepCap { rx, seq: 0 }),
        Box::new(CountingEnc {
            passthrough: false,
            idr_encoded: Arc::clone(&idr_encoded),
            p_encoded: Arc::clone(&p_encoded),
        }),
        clock,
    )
    .expect("with_parts");
    host.handshake().expect("handshake");

    // 首帧 IDR + 第 2 帧 P，建立稳态。
    tx.send(10_000).unwrap();
    wait_until(
        || {
            let _ = host.tick(Duration::ZERO).expect("tick");
            idr_encoded.load(Ordering::SeqCst) == 1 && host.last_sent_frame_seq.is_some()
        },
        "initial IDR",
    );
    clock_us.store(30_000, Ordering::Release);
    tx.send(30_000).unwrap();
    wait_until(
        || {
            let _ = host.tick(Duration::ZERO).expect("tick");
            p_encoded.load(Ordering::SeqCst) == 1
        },
        "initial P frame",
    );

    // 路径 A：距上次发帧 <450ms 连续收到 5 条 WatchdogStall → 臂装 pending_idr；
    // >=450ms 第 6 条 WatchdogStall 命中 sup=1 → 必须撤销 pending_idr，下一帧编普通 P 帧。
    clock_us.store(200_000, Ordering::Release);
    for _ in 0..5 {
        push_idr_req(&inbox, proto::IdrReason::WatchdogStall);
    }
    let _ = host.tick(Duration::ZERO).expect("tick <450ms");
    assert!(host.pipeline.as_ref().unwrap().is_idr_pending());

    clock_us.store(600_000, Ordering::Release);
    push_idr_req(&inbox, proto::IdrReason::WatchdogStall);
    let _ = host.tick(Duration::ZERO).expect("tick >=450ms sup=1");
    assert!(!host.pipeline.as_ref().unwrap().is_idr_pending());

    clock_us.store(700_000, Ordering::Release);
    tx.send(700_000).unwrap();
    wait_until(
        || {
            let _ = host.tick(Duration::ZERO).expect("tick");
            p_encoded.load(Ordering::SeqCst) == 2
        },
        "next frame after sup=1 must encode as P",
    );
    assert_eq!(idr_encoded.load(Ordering::SeqCst), 1);

    // 路径 B：tx_dropped 翻转路径（首条 WatchdogStall 在 tx_dropped 增长时被转发，
    // 随后发新 P 帧对齐 last_frame_sent_tx_dropped，静屏 >=450ms 重试命中 sup=1 撤销 pending_idr）。
    tx_dropped.store(5, Ordering::Release);
    clock_us.store(1_300_000, Ordering::Release);
    push_idr_req(&inbox, proto::IdrReason::WatchdogStall);
    let _ = host.tick(Duration::ZERO).expect("tick tx_dropped mismatch");
    assert!(host.pipeline.as_ref().unwrap().is_idr_pending());
    // 同步 last_frame_sent_tx_dropped == current_tx_dropped（模拟静屏重试窗口已无新增丢包）。
    host.last_frame_sent_tx_dropped = 5;
    clock_us.store(1_800_000, Ordering::Release);
    push_idr_req(&inbox, proto::IdrReason::WatchdogStall);
    let _ = host
        .tick(Duration::ZERO)
        .expect("tick tx_dropped flip sup=1");
    assert!(!host.pipeline.as_ref().unwrap().is_idr_pending());

    // 路径 C：idr_draining_in_pacer 暂存纯 WatchdogStall（刚发完 IDR 50ms < 450ms），排空放行后遇 sup=1 仍可撤销。
    host.last_frame_sent_at = Some(1_800_000);
    host.last_idr_sent_at = Some(1_800_000);
    queued_idr_bytes.store(65_536, Ordering::Release);
    clock_us.store(1_850_000, Ordering::Release);
    push_idr_req(&inbox, proto::IdrReason::WatchdogStall);
    let _ = host.tick(Duration::ZERO).expect("defer watchdog");
    assert!(host.deferred_idr_request);
    assert_eq!(
        host.deferred_idr_reason,
        Some(proto::IdrReason::WatchdogStall)
    );
    queued_idr_bytes.store(0, Ordering::Release);
    let _ = host.tick(Duration::ZERO).expect("flush deferred watchdog");
    assert!(!host.deferred_idr_request);
    assert!(host.pipeline.as_ref().unwrap().is_idr_pending());
    clock_us.store(2_400_000, Ordering::Release);
    push_idr_req(&inbox, proto::IdrReason::WatchdogStall);
    let _ = host
        .tick(Duration::ZERO)
        .expect("sup cancels flushed watchdog");
    assert!(!host.pipeline.as_ref().unwrap().is_idr_pending());

    // 路径 D（负向安全红线）：收到 DecoderNeedKeyframe / ReconnectRecovery / path_switch / resume_media 后，
    // >=450ms 到达 WatchdogStall 严禁撤销 pending_idr、严禁静屏抑制回发旧帧 IdrAck。
    for setup in ["decoder", "reconnect", "path_switch", "resume_media"] {
        let sup_before = host.idr_requests_suppressed_static_total;
        let acks_before = reliable_out.lock().unwrap().len();
        match setup {
            "decoder" => {
                push_idr_req(&inbox, proto::IdrReason::DecoderNeedKeyframe);
                let _ = host.tick(Duration::ZERO).expect("decoder req");
            }
            "reconnect" => {
                push_idr_req(&inbox, proto::IdrReason::ReconnectRecovery);
                let _ = host.tick(Duration::ZERO).expect("reconnect req");
            }
            "path_switch" => {
                host.request_idr_on_path_switch();
            }
            "resume_media" => {
                host.resume_media().expect("resume_media");
            }
            _ => unreachable!(),
        }
        assert!(
            host.pipeline.as_ref().unwrap().has_mandatory_idr_pending(),
            "setup={setup}"
        );
        clock_us.fetch_add(600_000, Ordering::AcqRel);
        push_idr_req(&inbox, proto::IdrReason::WatchdogStall);
        let _ = host.tick(Duration::ZERO).expect("wd after mandatory");
        assert_eq!(
            host.idr_requests_suppressed_static_total, sup_before,
            "setup={setup}: 强制 IDR 挂起期严禁走静屏抑制"
        );
        assert_eq!(
            reliable_out.lock().unwrap().len(),
            acks_before,
            "setup={setup}: 强制 IDR 挂起期严禁发旧帧 IdrAck"
        );
        assert!(
            host.pipeline.as_ref().unwrap().is_idr_pending(),
            "setup={setup}: 强制 IDR 严禁被撤销"
        );
        // 消费掉这张强制 IDR，为下一轮准备。
        let target_idrs = idr_encoded.load(Ordering::SeqCst) + 1;
        let ts = clock_us.fetch_add(20_000, Ordering::AcqRel) as u32;
        tx.send(ts).unwrap();
        wait_until(
            || {
                let _ = host.tick(Duration::ZERO).expect("tick");
                idr_encoded.load(Ordering::SeqCst) >= target_idrs
            },
            "mandatory IDR emitted",
        );
    }

    host.close(ByeReason::Normal).expect("close");
}

#[test]
fn window_stream_sup_cancels_watchdog_only_and_preserves_mandatory_staggered_and_passthrough() {
    let (_d_tx, d_rx) = mpsc::channel();
    let (w_tx, w_rx) = mpsc::channel();
    let w_idr = Arc::new(AtomicUsize::new(0));
    let w_p = Arc::new(AtomicUsize::new(0));
    let inbox = Arc::new(Mutex::new(VecDeque::new()));
    let reliable_out = Arc::new(Mutex::new(Vec::new()));
    let tx_dropped = Arc::new(AtomicU64::new(0));
    let queued_idr_bytes = Arc::new(AtomicUsize::new(0));
    let clock_us = Arc::new(AtomicU64::new(10_000));
    let clock_c = Arc::clone(&clock_us);
    let clock: SessionClock = Arc::new(move || clock_c.load(Ordering::Acquire) as u32);

    let (inj, _) = RecordingInjector::new();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));

    let transport = ControllableTransport {
        inner: mock,
        inbox: Arc::clone(&inbox),
        reliable_out: Arc::clone(&reliable_out),
        tx_dropped: Arc::clone(&tx_dropped),
        queued_idr_bytes: Arc::clone(&queued_idr_bytes),
    };
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(transport),
        Box::new(StepCap { rx: d_rx, seq: 0 }),
        Box::new(CountingEnc {
            passthrough: false,
            idr_encoded: Arc::new(AtomicUsize::new(0)),
            p_encoded: Arc::new(AtomicUsize::new(0)),
        }),
        clock,
    )
    .expect("with_parts");
    host.handshake().expect("handshake");

    let sid = host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(88, Resolution::new(64, 64)),
            Box::new(StepCap { rx: w_rx, seq: 0 }),
            Box::new(CountingEnc {
                passthrough: false,
                idr_encoded: Arc::clone(&w_idr),
                p_encoded: Arc::clone(&w_p),
            }),
        )
        .expect("open window stream");

    // 编出窗口首帧 IDR + 普通 P 帧。
    w_tx.send(10_000).unwrap();
    wait_until(
        || {
            let _ = host.tick(Duration::ZERO).expect("tick");
            w_idr.load(Ordering::SeqCst) == 1
        },
        "window initial IDR",
    );
    clock_us.store(30_000, Ordering::Release);
    w_tx.send(30_000).unwrap();
    wait_until(
        || {
            let _ = host.tick(Duration::ZERO).expect("tick");
            w_p.load(Ordering::SeqCst) == 1
        },
        "window initial P",
    );

    // 1) <450ms WatchdogStall 臂装 → >=450ms sup=1 撤销 pending_idr，下一帧为 P 帧。
    clock_us.store(200_000, Ordering::Release);
    assert_eq!(
        host.request_window_idr(sid, proto::IdrReason::WatchdogStall as u8),
        None
    );
    assert!(host.window_streams[&sid].pipeline.is_idr_pending());

    clock_us.store(600_000, Ordering::Release);
    assert!(
        host.request_window_idr(sid, proto::IdrReason::WatchdogStall as u8)
            .is_some(),
        ">=450ms 纯 watchdog 窗口请求应触发静屏抑制"
    );
    assert!(!host.window_streams[&sid].pipeline.is_idr_pending());

    clock_us.store(700_000, Ordering::Release);
    w_tx.send(700_000).unwrap();
    wait_until(
        || {
            let _ = host.tick(Duration::ZERO).expect("tick");
            w_p.load(Ordering::SeqCst) == 2
        },
        "window next frame encodes as P after cancel",
    );
    assert_eq!(w_idr.load(Ordering::SeqCst), 1);

    // 2) DecoderNeedKeyframe 后 >=450ms WatchdogStall 绝不抑制也不撤销。
    assert_eq!(
        host.request_window_idr(sid, proto::IdrReason::DecoderNeedKeyframe as u8),
        None
    );
    clock_us.store(1_300_000, Ordering::Release);
    assert_eq!(
        host.request_window_idr(sid, proto::IdrReason::WatchdogStall as u8),
        None
    );
    assert!(host.window_streams[&sid].pipeline.is_idr_pending());
    // 消费强制 IDR。
    w_tx.send(1_320_000).unwrap();
    wait_until(
        || {
            let _ = host.tick(Duration::ZERO).expect("tick");
            w_idr.load(Ordering::SeqCst) == 2
        },
        "window mandatory IDR emitted",
    );

    // 3) staggered_idr_at_us 挂起期间 >=450ms WatchdogStall 严禁静屏抑制。
    host.window_streams
        .get_mut(&sid)
        .unwrap()
        .staggered_idr_at_us = Some(2_000_000);
    clock_us.store(1_900_000, Ordering::Release);
    assert_eq!(
        host.request_window_idr(sid, proto::IdrReason::WatchdogStall as u8),
        None,
        "staggered_idr_at_us 挂起时严禁走静屏抑制"
    );
    host.window_streams
        .get_mut(&sid)
        .unwrap()
        .staggered_idr_at_us = None;

    // 4) 预编码透传窗口流处于 is_waiting_passthrough_idr() 时严禁静屏抑制。
    let (_wp_tx, wp_rx) = mpsc::channel();
    let sid_pt = host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(89, Resolution::new(64, 64)),
            Box::new(StepCap { rx: wp_rx, seq: 0 }),
            Box::new(CountingEnc {
                passthrough: true,
                idr_encoded: Arc::new(AtomicUsize::new(0)),
                p_encoded: Arc::new(AtomicUsize::new(0)),
            }),
        )
        .expect("open passthrough window stream");
    host.window_streams
        .get_mut(&sid_pt)
        .unwrap()
        .last_frame_sent_at = Some(10_000);
    host.window_streams
        .get_mut(&sid_pt)
        .unwrap()
        .last_sent_frame_seq = Some(1);
    assert!(host.window_streams[&sid_pt]
        .pipeline
        .is_waiting_passthrough_idr());
    assert_eq!(
        host.request_window_idr(sid_pt, proto::IdrReason::WatchdogStall as u8),
        None,
        "透传窗口流等待新 IDR 重建参考链期严禁静屏抑制"
    );

    host.close(ByeReason::Normal).expect("close");
}
