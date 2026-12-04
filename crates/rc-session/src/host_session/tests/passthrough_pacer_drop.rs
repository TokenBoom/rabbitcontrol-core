use super::*;
use rc_capture::{CaptureBackend, CapturedFrame, DisplayInfo, FrameTexture, InvalidationReason};
use rc_encode::{BitstreamFormat, Codec, EncodedFrame, Encoder, EncoderCaps};
use rc_types::{CaptureSeq, CpuFrame, DisplayId, FrameKind, PixelFormat, Resolution, Timestamp};
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;

#[derive(Clone)]
struct Pkt {
    is_keyframe: bool,
}

struct ChanCap {
    rx: Receiver<(Pkt, u32)>,
    seq: u64,
}

impl CaptureBackend for ChanCap {
    fn next_frame(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>> {
        match self.rx.recv_timeout(timeout) {
            Ok((pkt, ts)) => {
                self.seq += 1;
                Ok(Some(CapturedFrame {
                    texture: FrameTexture::Cpu(CpuFrame {
                        width: 1,
                        height: 1,
                        format: PixelFormat::Bgra8,
                        stride: 4,
                        data: vec![0; 4],
                    }),
                    timestamp: Timestamp(ts),
                    dirty: None,
                    seq: CaptureSeq(self.seq),
                    is_repeat: false,
                    resource_guard: Some(Arc::new(pkt)),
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

struct PassthroughEnc {
    request_idr_calls: Arc<AtomicUsize>,
}

impl Encoder for PassthroughEnc {
    fn is_pre_encoded_passthrough(&self) -> bool {
        true
    }

    fn encode(
        &mut self,
        frame: &CapturedFrame,
        _force_idr: bool,
        _deadline_ts: Timestamp,
    ) -> Result<EncodedFrame> {
        let pkt = frame
            .resource_guard
            .as_ref()
            .and_then(|g| g.downcast_ref::<Pkt>())
            .expect("pkt");
        Ok(EncodedFrame {
            data: vec![0, 0, 0, 1, if pkt.is_keyframe { 0x65 } else { 0x41 }, 0xaa],
            kind: if pkt.is_keyframe {
                FrameKind::Idr
            } else {
                FrameKind::P
            },
            is_keyframe: pkt.is_keyframe,
            encode_done_ts: frame.timestamp,
        })
    }

    fn capabilities(&self) -> EncoderCaps {
        EncoderCaps {
            codec: Codec::H264,
            hardware: true,
            max_resolution: Resolution::new(3840, 2160),
            bitstream_format: BitstreamFormat::AnnexB,
            profiles: &[66],
        }
    }

    fn set_bitrate(&mut self, _bps: u32) -> Result<()> {
        Ok(())
    }

    fn request_idr(&mut self) {
        self.request_idr_calls.fetch_add(1, Ordering::SeqCst);
    }

    fn flush(&mut self) -> Result<Vec<EncodedFrame>> {
        Ok(Vec::new())
    }
}

struct DroppingTransport {
    inner: MockTransport,
    extra_events: Arc<Mutex<std::collections::VecDeque<NetEvent>>>,
    drop_next_send: Arc<AtomicBool>,
    dropped_datagrams: Arc<AtomicU64>,
    queued_idr_bytes: Arc<AtomicUsize>,
    sent_count: Arc<AtomicUsize>,
    tail_drop_enabled: Arc<AtomicBool>,
}

impl Transport for DroppingTransport {
    fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
        self.sent_count.fetch_add(1, Ordering::SeqCst);
        if self.drop_next_send.swap(false, Ordering::AcqRel) {
            self.dropped_datagrams.fetch_add(1, Ordering::AcqRel);
            return Ok(());
        }
        self.inner.send_datagram(data)
    }

    fn send_reliable(&mut self, data: &[u8]) -> Result<()> {
        self.inner.send_reliable(data)
    }

    fn send_reliable_urgent(&mut self, data: &[u8]) -> Result<()> {
        self.inner.send_reliable_urgent(data)
    }

    fn poll(&mut self, timeout: Duration) -> Result<Vec<NetEvent>> {
        let mut evs = self.inner.poll(timeout)?;
        evs.extend(self.extra_events.lock().expect("extra_events").drain(..));
        Ok(evs)
    }

    fn stats(&self) -> rc_net::NetStats {
        self.inner.stats()
    }

    fn set_tail_drop_non_idr(&mut self, enabled: bool) {
        self.tail_drop_enabled.store(enabled, Ordering::Release);
    }

    fn tx_queued_idr_bytes(&self) -> usize {
        self.queued_idr_bytes.load(Ordering::Acquire)
    }

    fn tx_dropped_datagrams(&self) -> u64 {
        self.dropped_datagrams.load(Ordering::Acquire)
    }
}

fn wait_for(cond: impl FnMut() -> bool, msg: &str) {
    let mut cond = cond;
    let deadline = Instant::now() + Duration::from_secs(3);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for: {msg}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn host_session_passthrough_pacer_drop_triggers_idr_and_defers_while_idr_draining() {
    let (tx, rx) = mpsc::channel();
    let request_idr_calls = Arc::new(AtomicUsize::new(0));
    let drop_next_send = Arc::new(AtomicBool::new(false));
    let dropped_datagrams = Arc::new(AtomicU64::new(0));
    let queued_idr_bytes = Arc::new(AtomicUsize::new(0));
    let sent_count = Arc::new(AtomicUsize::new(0));
    let tail_drop_enabled = Arc::new(AtomicBool::new(false));
    let clock_us = Arc::new(AtomicU64::new(0));
    let clock_for_host = Arc::clone(&clock_us);
    let clock: SessionClock = Arc::new(move || clock_for_host.load(Ordering::Acquire) as u32);

    let (inj, _) = RecordingInjector::new();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));
    let mock_inbox = Arc::new(Mutex::new(std::collections::VecDeque::new()));

    let transport = DroppingTransport {
        inner: mock,
        extra_events: Arc::clone(&mock_inbox),
        drop_next_send: Arc::clone(&drop_next_send),
        dropped_datagrams: Arc::clone(&dropped_datagrams),
        queued_idr_bytes: Arc::clone(&queued_idr_bytes),
        sent_count: Arc::clone(&sent_count),
        tail_drop_enabled: Arc::clone(&tail_drop_enabled),
    };
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(transport),
        Box::new(ChanCap { rx, seq: 0 }),
        Box::new(PassthroughEnc {
            request_idr_calls: Arc::clone(&request_idr_calls),
        }),
        clock,
    )
    .expect("with_parts");
    host.handshake().expect("handshake");

    // 1) 新 IDR 发出时自动启用 transport.set_tail_drop_non_idr(true)，
    //    且即便模拟 Pacer 淘汰了旧 P 帧（dropped_datagrams 增长），也不得误触发断链与 RequestIdr。
    drop_next_send.store(true, Ordering::Release);
    tx.send((Pkt { is_keyframe: true }, 1_000)).unwrap();
    wait_for(
        || {
            let _ = host.tick(Duration::ZERO).expect("tick");
            sent_count.load(Ordering::SeqCst) >= 1
        },
        "initial IDR sent",
    );
    assert!(
        tail_drop_enabled.load(Ordering::Acquire),
        "预编码透传模式必须自动对 transport 启用 tail_drop_non_idr"
    );
    assert_eq!(request_idr_calls.load(Ordering::SeqCst), 0);
    assert!(!host.deferred_idr_request);

    // 2) queued_idr_bytes == 0 时 P 帧被 Pacer 整帧淘汰：立即触发 encoder.request_idr() 并拦截后续断链 P 帧。
    drop_next_send.store(true, Ordering::Release);
    tx.send((Pkt { is_keyframe: false }, 2_000)).unwrap();
    wait_for(
        || {
            let _ = host.tick(Duration::ZERO).expect("tick");
            request_idr_calls.load(Ordering::SeqCst) == 1
        },
        "immediate RequestIdr after Pacer P-frame drop",
    );
    let sent_after_drop = sent_count.load(Ordering::SeqCst);
    tx.send((Pkt { is_keyframe: false }, 3_000)).unwrap();
    wait_for(
        || {
            let _ = host.tick(Duration::ZERO).expect("tick");
            host.pipeline_diag_snapshot()
                .is_some_and(|s| s.enc_done_dropped_post >= 1)
        },
        "broken P frame dropped by HostPipeline",
    );
    assert_eq!(
        sent_count.load(Ordering::SeqCst),
        sent_after_drop,
        "断链 P 帧不得发往 transport"
    );

    // 2b) P1-1 回归：处于 passthrough_drop_until_idr 状态且距上次发帧 >= 450ms 时，
    //     远端发来 WatchdogStall IdrRequest 绝不可被 suppress_static_watchdog 吞掉（防止 60s 冻屏）。
    clock_us.store(1_000_000, Ordering::Release);
    let mut wd_buf = Vec::new();
    proto::ControlMessage::IdrRequest {
        reason: proto::IdrReason::WatchdogStall,
    }
    .encode(&mut wd_buf);
    mock_inbox
        .lock()
        .expect("inbox")
        .push_back(NetEvent::Reliable(wd_buf));
    wait_for(
        || {
            let _ = host.tick(Duration::ZERO).expect("tick");
            request_idr_calls.load(Ordering::SeqCst) == 2
        },
        "WatchdogStall must NOT be suppressed while waiting for passthrough IDR",
    );

    // 3) 新 IDR 恢复后，模拟 queued_idr_bytes > 0 期间再次发生 P 帧被 Pacer 淘汰：
    //    必须立即拦截后续 P 帧，但延迟到 queued_idr_bytes == 0 后才触发下一次 RequestIdr。
    tx.send((Pkt { is_keyframe: true }, 4_000)).unwrap();
    wait_for(
        || {
            let _ = host.tick(Duration::ZERO).expect("tick");
            sent_count.load(Ordering::SeqCst) > sent_after_drop
        },
        "recovery IDR sent",
    );
    let sent_after_idr = sent_count.load(Ordering::SeqCst);
    queued_idr_bytes.store(65_536, Ordering::Release);
    drop_next_send.store(true, Ordering::Release);
    tx.send((Pkt { is_keyframe: false }, 5_000)).unwrap();
    wait_for(
        || {
            let _ = host.tick(Duration::ZERO).expect("tick");
            sent_count.load(Ordering::SeqCst) > sent_after_idr
        },
        "P frame attempted while IDR draining",
    );
    assert!(
        host.deferred_idr_request,
        "旧 IDR 排空期间必须挂起 deferred_idr_request 防双 IDR 相撞"
    );
    assert_eq!(
        request_idr_calls.load(Ordering::SeqCst),
        2,
        "旧 IDR 尚未排空前不得提前再发 RequestIdr"
    );

    // 旧 IDR 排空归零后下一拍自动补发 RequestIdr。
    queued_idr_bytes.store(0, Ordering::Release);
    wait_for(
        || {
            let _ = host.tick(Duration::ZERO).expect("tick");
            request_idr_calls.load(Ordering::SeqCst) == 3
        },
        "deferred RequestIdr flushed after queued_idr_bytes == 0",
    );
    assert!(!host.deferred_idr_request);

    host.close(ByeReason::Normal).expect("close");
}
