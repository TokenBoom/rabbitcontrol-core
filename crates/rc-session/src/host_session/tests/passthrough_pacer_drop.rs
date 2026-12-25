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

/// 可配置非透传/透传编码器：每次按输入 `Pkt` 与自定义载荷大小产出真实分片，
/// 用于验证超大自毁 IDR（含单帧批与 `[自毁 IDR, 正常 P]` 混合批）零幽灵 `IdrAck`。
struct SizedEnc {
    passthrough: bool,
    idr_payload_len: usize,
    p_payload_len: usize,
}

impl Encoder for SizedEnc {
    fn is_pre_encoded_passthrough(&self) -> bool {
        self.passthrough
    }

    fn encode(
        &mut self,
        frame: &CapturedFrame,
        force_idr: bool,
        _deadline_ts: Timestamp,
    ) -> Result<EncodedFrame> {
        let pkt = frame
            .resource_guard
            .as_ref()
            .and_then(|g| g.downcast_ref::<Pkt>())
            .expect("pkt");
        let is_idr = pkt.is_keyframe || (!self.passthrough && force_idr);
        let len = if is_idr {
            self.idr_payload_len
        } else {
            self.p_payload_len
        };
        let mut data = vec![0xab; len.max(6)];
        data[0..5].copy_from_slice(&[0, 0, 0, 1, if is_idr { 0x65 } else { 0x41 }]);
        Ok(EncodedFrame {
            data,
            kind: if is_idr { FrameKind::Idr } else { FrameKind::P },
            is_keyframe: is_idr,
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

    fn request_idr(&mut self) {}

    fn flush(&mut self) -> Result<Vec<EncodedFrame>> {
        Ok(Vec::new())
    }
}

/// 接入真实 `rc_net::Pacer` 的 Transport 替身（复刻 `QuicTransport::send_datagrams_owned`
/// 的 `purged_prior` 扣减语义，供非透传超大 IDR 自毁回归直接验证）。
struct PacerBackedTransport {
    inner: MockTransport,
    pacer: rc_net::pacer::Pacer,
    reliable_out: Arc<Mutex<Vec<Vec<u8>>>>,
    datagram_attempts: Arc<AtomicUsize>,
}

impl Transport for PacerBackedTransport {
    fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
        self.datagram_attempts.fetch_add(1, Ordering::SeqCst);
        let _ = self.pacer.enqueue_checked(data.to_vec());
        Ok(())
    }

    fn send_datagrams_owned(&mut self, datagrams: Vec<Vec<u8>>) -> Result<usize> {
        let mut sent = 0usize;
        for data in datagrams {
            self.datagram_attempts.fetch_add(1, Ordering::SeqCst);
            match self.pacer.enqueue_checked(data) {
                rc_net::pacer::EnqueueOutcome::Accepted => sent += 1,
                rc_net::pacer::EnqueueOutcome::Abandoned { purged_prior } => {
                    sent = sent.saturating_sub(purged_prior);
                }
            }
        }
        Ok(sent)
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
        self.inner.poll(timeout)
    }

    fn stats(&self) -> rc_net::NetStats {
        self.inner.stats()
    }

    fn tx_abandoned_idr_frames(&self) -> u64 {
        self.pacer.abandoned_idr_frames()
    }

    fn tx_dropped_datagrams(&self) -> u64 {
        self.pacer.dropped_packets()
    }

    fn tx_queued_bytes(&self) -> usize {
        self.pacer.queued_bytes()
    }

    fn tx_queued_idr_bytes(&self) -> usize {
        self.pacer.queued_idr_bytes()
    }

    fn tx_queued_idr_bytes_for_stream(&self, stream_id: u8) -> usize {
        self.pacer.queued_idr_bytes_for_stream(stream_id)
    }
}

/// 不重写 `send_datagrams_owned` 的默认 trait 实现替身：
/// 可模拟“默认 `send_datagram` 循环返回 `Ok(())` 却递增 `abandoned_idr_frames`”
/// 以及“`send_datagram` 返回 `WouldBlock`（`sent == 0` 且不增 `abandoned_idr_frames`）”两类防御场景。
struct DefaultBehaviorAbandonTransport {
    inner: MockTransport,
    reliable_out: Arc<Mutex<Vec<Vec<u8>>>>,
    mode: Arc<AtomicUsize>, // 0 = normal, 1 = abandon_idr_with_ok, 2 = would_block_zero_sent
    abandoned_idr: Arc<AtomicU64>,
    datagram_calls: Arc<AtomicUsize>,
}

impl Transport for DefaultBehaviorAbandonTransport {
    fn send_datagram(&mut self, data: &[u8]) -> Result<()> {
        self.datagram_calls.fetch_add(1, Ordering::SeqCst);
        let is_idr = rc_proto::MediaHeader::parse(data).is_ok_and(|h| h.is_idr());
        match self.mode.load(Ordering::Acquire) {
            1 if is_idr => {
                // 模拟未扣减 `purged_prior` 的默认 Transport：单包返回 Ok(()) 但记录 IDR 自毁。
                self.abandoned_idr.fetch_add(1, Ordering::AcqRel);
                Ok(())
            }
            2 if is_idr => Err(Error::would_block("would block")),
            _ => self.inner.send_datagram(data),
        }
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
        self.inner.poll(timeout)
    }

    fn stats(&self) -> rc_net::NetStats {
        self.inner.stats()
    }

    fn tx_abandoned_idr_frames(&self) -> u64 {
        self.abandoned_idr.load(Ordering::Acquire)
    }
}

fn idr_ack_seqs_from_reliable(reliable_out: &Arc<Mutex<Vec<Vec<u8>>>>) -> Vec<u64> {
    reliable_out
        .lock()
        .expect("reliable_out")
        .iter()
        .filter_map(|raw| match proto::ControlMessage::decode(raw).ok()? {
            proto::ControlMessage::IdrAck { frame_seq } => Some(frame_seq),
            _ => None,
        })
        .collect()
}

/// R1.2 回归：非透传桌面流在真实 `Pacer` 下编出 >1 MiB 自毁病态 IDR 时：
/// 1) 发出 `ControlMessage::IdrAck` 数量严格为 0；
/// 2) `last_sent_frame_seq` 不推进到自毁 IDR 序号且 `report.datagrams_sent == 0`；
/// 3) 紧接着发送的正常 P 帧可正常入队并推进 `last_sent_frame_seq`，仍零幽灵 `IdrAck`。
#[test]
fn host_session_non_passthrough_abandoned_idr_emits_no_ghost_ack_and_preserves_last_sent_seq() {
    let (tx, rx) = mpsc::channel();
    let reliable_out = Arc::new(Mutex::new(Vec::new()));
    let datagram_attempts = Arc::new(AtomicUsize::new(0));
    let clock_us = Arc::new(AtomicU64::new(10_000));
    let clock_for_host = Arc::clone(&clock_us);
    let clock: SessionClock = Arc::new(move || clock_for_host.load(Ordering::Acquire) as u32);

    let (inj, _) = RecordingInjector::new();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));

    let transport = PacerBackedTransport {
        inner: mock,
        pacer: rc_net::pacer::Pacer::new(60_000_000),
        reliable_out: Arc::clone(&reliable_out),
        datagram_attempts: Arc::clone(&datagram_attempts),
    };
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(transport),
        Box::new(ChanCap { rx, seq: 0 }),
        Box::new(SizedEnc {
            passthrough: false,
            // 1.15 MiB > 1 MiB 单帧 IDR 硬上限，必然在 Pacer 中自毁。
            idr_payload_len: 1_150_000,
            p_payload_len: 256,
        }),
        clock,
    )
    .expect("with_parts");
    host.handshake().expect("handshake");

    // 1) 单帧自毁 IDR：零幽灵 IdrAck、last_sent_frame_seq 保持 None、last_frame_sent_at 不刷新。
    tx.send((Pkt { is_keyframe: true }, 10_000)).unwrap();
    let mut saw_abandon_tick_sent = 0usize;
    wait_for(
        || {
            let r = host.tick(Duration::ZERO).expect("tick");
            saw_abandon_tick_sent += r.datagrams_sent;
            datagram_attempts.load(Ordering::SeqCst) > 0
        },
        "abandoned pathological IDR attempted",
    );
    assert_eq!(
        saw_abandon_tick_sent, 0,
        "纯自毁 IDR 批 datagrams_sent 必须为 0"
    );
    assert!(
        idr_ack_seqs_from_reliable(&reliable_out).is_empty(),
        "自毁 IDR 严禁下发幽灵 IdrAck"
    );
    assert_eq!(host.last_sent_frame_seq, None);
    assert_eq!(host.last_frame_sent_at, None);

    // 2) 后续正常 P 帧正常入队并推进 last_sent_frame_seq，且绝不补发旧自毁 IDR 的 IdrAck。
    let prev_attempts = datagram_attempts.load(Ordering::SeqCst);
    tx.send((Pkt { is_keyframe: false }, 20_000)).unwrap();
    let mut p_sent = 0usize;
    wait_for(
        || {
            let r = host.tick(Duration::ZERO).expect("tick");
            p_sent += r.datagrams_sent;
            datagram_attempts.load(Ordering::SeqCst) > prev_attempts && p_sent > 0
        },
        "subsequent normal P frame sent",
    );
    assert!(idr_ack_seqs_from_reliable(&reliable_out).is_empty());
    let seq_after_first_p = host.last_sent_frame_seq.expect("P frame seq");

    // 3) 混合批（[自毁 IDR, 正常 P] 同拍到达）：P 帧正常入队并推进 last_sent_frame_seq，
    //    但同批自毁 IDR 仍严格 0 幽灵 IdrAck。
    let prev_attempts_mix = datagram_attempts.load(Ordering::SeqCst);
    tx.send((Pkt { is_keyframe: true }, 30_000)).unwrap();
    tx.send((Pkt { is_keyframe: false }, 40_000)).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    wait_for(
        || {
            let _ = host.tick(Duration::ZERO).expect("tick");
            datagram_attempts.load(Ordering::SeqCst) > prev_attempts_mix
                && host
                    .last_sent_frame_seq
                    .is_some_and(|s| s > seq_after_first_p)
        },
        "mixed [abandoned IDR, normal P] batch processed",
    );
    assert!(
        idr_ack_seqs_from_reliable(&reliable_out).is_empty(),
        "混合批中的自毁 IDR 绝不可借同批 P 帧的 total_sent > 0 混出幽灵 IdrAck"
    );

    host.close(ByeReason::Normal).expect("close");
}

/// R1.2 回归（透传分支双防线）：
/// 1) 默认未扣减 `purged_prior` Transport 报告 `abandoned_idr_frames` 递增 → 零幽灵 `IdrAck`、
///    `datagrams_sent == 0`、`last_sent_frame_seq` 不前进；
/// 2) Transport 对 IDR 返回 `sent == 0`（未递增 `abandoned_idr_frames`）→ 零幽灵 `IdrAck`、
///    `last_sent_frame_seq` 不前进。
#[test]
fn host_session_passthrough_abandoned_or_zero_sent_idr_emits_no_ghost_ack() {
    for mode_val in [1usize, 2usize] {
        let (tx, rx) = mpsc::channel();
        let reliable_out = Arc::new(Mutex::new(Vec::new()));
        let mode = Arc::new(AtomicUsize::new(mode_val));
        let abandoned_idr = Arc::new(AtomicU64::new(0));
        let datagram_calls = Arc::new(AtomicUsize::new(0));
        let clock: SessionClock = Arc::new(|| 10_000);

        let (inj, _) = RecordingInjector::new();
        let mut mock = MockTransport::new();
        mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));

        let transport = DefaultBehaviorAbandonTransport {
            inner: mock,
            reliable_out: Arc::clone(&reliable_out),
            mode: Arc::clone(&mode),
            abandoned_idr: Arc::clone(&abandoned_idr),
            datagram_calls: Arc::clone(&datagram_calls),
        };
        let mut host = HostSession::with_parts(
            host_cfg(Box::new(inj)),
            Box::new(transport),
            Box::new(ChanCap { rx, seq: 0 }),
            Box::new(SizedEnc {
                passthrough: true,
                idr_payload_len: 128,
                p_payload_len: 64,
            }),
            clock,
        )
        .expect("with_parts");
        host.handshake().expect("handshake");

        tx.send((Pkt { is_keyframe: true }, 10_000)).unwrap();
        let mut total_sent = 0usize;
        wait_for(
            || {
                let r = host.tick(Duration::ZERO).expect("tick");
                total_sent += r.datagrams_sent;
                datagram_calls.load(Ordering::SeqCst) > 0
            },
            "passthrough IDR attempted",
        );
        assert_eq!(
            total_sent, 0,
            "mode={mode_val}: 未入队 IDR 不得计入 datagrams_sent"
        );
        assert!(
            idr_ack_seqs_from_reliable(&reliable_out).is_empty(),
            "mode={mode_val}: 不得下发幽灵 IdrAck"
        );
        assert_eq!(host.last_sent_frame_seq, None);
        assert_eq!(host.last_frame_sent_at, None);

        host.close(ByeReason::Normal).expect("close");
    }
}

/// R1.3 回归：窗口流在未扣减 `purged_prior` 的默认 `Transport` 上遭遇 `abandoned_idr_frames` 递增时，
/// 严禁累加 `report.datagrams_sent`、严禁置位 `ws.tx_drain_pending`、严禁推送 `WindowIdrAck` 或推进 `last_sent_frame_seq`。
#[test]
fn host_session_window_stream_default_transport_abandoned_idr_emits_no_ghost_ack_or_accounting() {
    let (_d_tx, d_rx) = mpsc::channel();
    let (w_tx, w_rx) = mpsc::channel();
    let reliable_out = Arc::new(Mutex::new(Vec::new()));
    let mode = Arc::new(AtomicUsize::new(1)); // abandon_idr_with_ok
    let abandoned_idr = Arc::new(AtomicU64::new(0));
    let datagram_calls = Arc::new(AtomicUsize::new(0));
    let clock: SessionClock = Arc::new(|| 10_000);

    let (inj, _) = RecordingInjector::new();
    let mut mock = MockTransport::new();
    mock.deliver_reliable(&hello_msg(caps(), proto::AuthMethod::None));

    let transport = DefaultBehaviorAbandonTransport {
        inner: mock,
        reliable_out: Arc::clone(&reliable_out),
        mode: Arc::clone(&mode),
        abandoned_idr: Arc::clone(&abandoned_idr),
        datagram_calls: Arc::clone(&datagram_calls),
    };
    let mut host = HostSession::with_parts(
        host_cfg(Box::new(inj)),
        Box::new(transport),
        Box::new(ChanCap { rx: d_rx, seq: 0 }),
        Box::new(SizedEnc {
            passthrough: false,
            idr_payload_len: 128,
            p_payload_len: 64,
        }),
        clock,
    )
    .expect("with_parts");
    host.handshake().expect("handshake");

    let stream_id = host
        .open_window_stream_with_encoder(
            WindowStreamConfig::new(77, Resolution::new(64, 64)),
            Box::new(ChanCap { rx: w_rx, seq: 0 }),
            Box::new(SizedEnc {
                passthrough: false,
                idr_payload_len: 128,
                p_payload_len: 64,
            }),
        )
        .expect("open window stream");

    w_tx.send((Pkt { is_keyframe: true }, 10_000)).unwrap();
    let mut total_sent = 0usize;
    wait_for(
        || {
            let r = host.tick(Duration::ZERO).expect("tick");
            total_sent += r.datagrams_sent;
            datagram_calls.load(Ordering::SeqCst) > 0
        },
        "window IDR attempted on default transport",
    );
    assert_eq!(total_sent, 0, "自毁窗口 IDR 不得计入 report.datagrams_sent");
    assert!(
        host.drain_window_idr_acks().is_empty(),
        "自毁窗口 IDR 严禁生成 WindowIdrAck"
    );
    let ws = host.window_streams.get(&stream_id).expect("ws");
    assert!(
        !ws.tx_drain_pending,
        "自毁窗口 IDR 不得置位 tx_drain_pending"
    );
    assert_eq!(
        ws.last_sent_frame_seq, None,
        "自毁窗口 IDR 不得推进 last_sent_frame_seq"
    );

    host.close(ByeReason::Normal).expect("close");
}
