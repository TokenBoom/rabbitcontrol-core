use super::*;
use rc_capture::{CaptureBackend, CapturedFrame, DisplayInfo, FrameTexture, InvalidationReason};
use rc_encode::{BitstreamFormat, Codec, EncodedFrame, Encoder, EncoderCaps};
use rc_types::{CaptureSeq, CpuFrame, DisplayId, FrameKind, PixelFormat, Resolution, Timestamp};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct StubCap {
    rx: Receiver<u32>,
    inv: Arc<Mutex<Option<InvalidationReason>>>,
    fail_rebuild: Arc<AtomicBool>,
    seq: u64,
}

impl CaptureBackend for StubCap {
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
        self.inv.lock().expect("inv").take()
    }

    fn rebuild(&mut self) -> Result<()> {
        if self.fail_rebuild.load(Ordering::Acquire) {
            return Err(Error::Capture {
                recoverable: true,
                msg: "simulated rebuild failure".into(),
            });
        }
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

struct StubEnc {
    passthrough: bool,
    fail_next: Arc<AtomicBool>,
    non_kf_next: Arc<AtomicBool>,
}

impl Encoder for StubEnc {
    fn is_pre_encoded_passthrough(&self) -> bool {
        self.passthrough
    }

    fn encode(
        &mut self,
        frame: &CapturedFrame,
        force_idr: bool,
        _deadline_ts: Timestamp,
    ) -> Result<EncodedFrame> {
        if self.fail_next.swap(false, Ordering::AcqRel) {
            return Err(Error::EncoderDroppedFrame {
                msg: "simulated overload".into(),
            });
        }
        let is_kf = if self.non_kf_next.swap(false, Ordering::AcqRel) {
            false
        } else {
            force_idr || frame.seq.0 == 1
        };
        Ok(EncodedFrame {
            data: vec![0, 0, 0, 1, if is_kf { 0x65 } else { 0x41 }, 0x11, 0x22],
            kind: if is_kf { FrameKind::Idr } else { FrameKind::P },
            is_keyframe: is_kf,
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

struct PipelineHarness {
    pipe: HostPipeline,
    tx: mpsc::Sender<u32>,
    inv: Arc<Mutex<Option<InvalidationReason>>>,
    fail_rebuild: Arc<AtomicBool>,
    fail_next: Arc<AtomicBool>,
    non_kf_next: Arc<AtomicBool>,
}

fn make_pipeline(passthrough: bool) -> PipelineHarness {
    let (tx, rx) = mpsc::channel();
    let inv = Arc::new(Mutex::new(None));
    let fail_rebuild = Arc::new(AtomicBool::new(false));
    let fail_next = Arc::new(AtomicBool::new(false));
    let non_kf_next = Arc::new(AtomicBool::new(false));
    let cfg = PipelineConfig {
        resolution: Resolution::new(64, 64),
        fps: 30,
        bitrate_bps: 1_000_000,
        prefer_hardware: false,
        target_latency_us: 22_000,
        trace_capacity: 64,
        diff: crate::DiffMode::TrustPlatform,
        clock_origin_us: None,
        max_packet_payload: rc_proto::MAX_PAYLOAD,
        ..PipelineConfig::default()
    };
    let pipe = HostPipeline::with_backends_paced(
        cfg,
        Box::new(StubCap {
            rx,
            inv: Arc::clone(&inv),
            fail_rebuild: Arc::clone(&fail_rebuild),
            seq: 0,
        }),
        Box::new(StubEnc {
            passthrough,
            fail_next: Arc::clone(&fail_next),
            non_kf_next: Arc::clone(&non_kf_next),
        }),
        false,
    )
    .expect("pipeline");
    PipelineHarness {
        pipe,
        tx,
        inv,
        fail_rebuild,
        fail_next,
        non_kf_next,
    }
}

fn send_and_drain_one(pipe: &mut HostPipeline, tx: &mpsc::Sender<u32>, ts: u32) -> Vec<Vec<u8>> {
    tx.send(ts).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Some(dgs) = pipe.tick(ts).expect("tick") {
            if !dgs.is_empty() {
                return dgs;
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    panic!("timed out waiting for pipeline output at ts={ts}");
}

#[test]
fn watchdog_only_pending_idr_can_be_canceled_but_mandatory_and_internal_paths_cannot() {
    let PipelineHarness {
        mut pipe,
        tx,
        inv,
        fail_next,
        non_kf_next,
        ..
    } = make_pipeline(false);

    // 1) 首帧 no_idr_yet == true：即使收到 request_idr_watchdog() 也严禁撤销。
    assert!(pipe.has_mandatory_idr_pending());
    pipe.request_idr_watchdog();
    assert!(pipe.has_mandatory_idr_pending());
    assert!(!pipe.cancel_watchdog_pending_idr());

    // 编出首帧 IDR 后进入常规稳态。
    let first = send_and_drain_one(&mut pipe, &tx, 1_000);
    assert!(datagram_header(&first[0]).unwrap().is_idr());
    assert!(!pipe.has_mandatory_idr_pending());
    assert!(!pipe.is_idr_pending());

    // 2) 纯 WatchdogStall 挂起后可精准撤销（重复 watchdog 保持可撤销）。
    pipe.request_idr_watchdog();
    pipe.request_idr_watchdog();
    assert!(pipe.is_idr_pending());
    assert!(!pipe.has_mandatory_idr_pending());
    assert!(pipe.cancel_watchdog_pending_idr());
    assert!(!pipe.is_idr_pending());
    assert!(!pipe.cancel_watchdog_pending_idr());

    // 下一帧应为普通 P 帧。
    let p_frame = send_and_drain_one(&mut pipe, &tx, 20_000);
    assert!(!datagram_header(&p_frame[0]).unwrap().is_idr());

    // 3) 强制 request_idr() 后即使叠加 request_idr_watchdog() 也绝不可撤销。
    pipe.request_idr_watchdog();
    pipe.request_idr();
    pipe.request_idr_watchdog();
    assert!(pipe.has_mandatory_idr_pending());
    assert!(!pipe.cancel_watchdog_pending_idr());
    assert!(pipe.is_idr_pending());
    let forced_idr = send_and_drain_one(&mut pipe, &tx, 40_000);
    assert!(datagram_header(&forced_idr[0]).unwrap().is_idr());

    // 4) 编码失败（EncodeDone::Err）自动转强制待编 IDR，绝不可被 watchdog 抑制撤销。
    pipe.request_idr_watchdog();
    fail_next.store(true, Ordering::Release);
    tx.send(60_000).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while pipe.enc_done_err == 0 {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for EncodeDone::Err"
        );
        let _ = pipe.tick(60_000).expect("tick");
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(pipe.has_mandatory_idr_pending());
    assert!(!pipe.cancel_watchdog_pending_idr());
    let recovered = send_and_drain_one(&mut pipe, &tx, 80_000);
    assert!(datagram_header(&recovered[0]).unwrap().is_idr());

    // 4b) 在途 IDR 实际产出非关键帧（!frame.is_keyframe）自动转强制待编 IDR，绝不可撤销。
    pipe.request_idr_watchdog();
    non_kf_next.store(true, Ordering::Release);
    let non_kf_out = send_and_drain_one(&mut pipe, &tx, 90_000);
    assert!(!datagram_header(&non_kf_out[0]).unwrap().is_idr());
    assert!(pipe.has_mandatory_idr_pending());
    assert!(!pipe.cancel_watchdog_pending_idr());
    let recovered_kf = send_and_drain_one(&mut pipe, &tx, 95_000);
    assert!(datagram_header(&recovered_kf[0]).unwrap().is_idr());

    // 4c) Decision::Drop { needs_keyframe: true }（过旧 IDR 帧被调度器丢弃）自动转强制待编 IDR，绝不可撤销。
    pipe.request_idr_watchdog();
    assert!(!pipe.has_mandatory_idr_pending());
    let stale_frame = CapturedFrame {
        texture: FrameTexture::Cpu(CpuFrame {
            width: 4,
            height: 4,
            format: PixelFormat::Bgra8,
            stride: 16,
            data: vec![0x77; 64],
        }),
        timestamp: Timestamp(1_000),
        dirty: None,
        seq: CaptureSeq(999),
        is_repeat: false,
        resource_guard: None,
    };
    let _ = pipe
        .process_frame(stale_frame, false, 500_000)
        .expect("stale IDR drop");
    assert!(
        pipe.has_mandatory_idr_pending(),
        "Decision::Drop {{ needs_keyframe: true }} 必须将 pending_idr 升级为强制态"
    );
    assert!(!pipe.cancel_watchdog_pending_idr());
    let recovered_drop = send_and_drain_one(&mut pipe, &tx, 520_000);
    assert!(datagram_header(&recovered_drop[0]).unwrap().is_idr());

    // 5) CapMsg::Rebuilt 内部置位强制 IDR，绝不可被 watchdog 抑制撤销。
    pipe.request_idr_watchdog();
    assert!(!pipe.has_mandatory_idr_pending());
    *inv.lock().expect("inv") = Some(InvalidationReason::DisplayChanged);
    let deadline = Instant::now() + Duration::from_secs(3);
    while !pipe.has_mandatory_idr_pending() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for CapMsg::Rebuilt"
        );
        let _ = pipe.tick(100_000).expect("tick");
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(!pipe.cancel_watchdog_pending_idr());

    // 6) idr_in_flight.is_some()：has_mandatory_idr_pending() == true 且 request_idr_watchdog() 幂等不叠加。
    pipe.pending_idr = false;
    pipe.pending_idr_watchdog_only = false;
    pipe.idr_in_flight = Some(rc_types::FrameSeq(99));
    assert!(pipe.has_mandatory_idr_pending());
    pipe.request_idr_watchdog();
    assert!(
        !pipe.pending_idr,
        "已有 IDR 在途编码时 request_idr_watchdog() 必须幂等不叠加第二张 pending_idr"
    );
    assert!(!pipe.cancel_watchdog_pending_idr());
    pipe.idr_in_flight = None;

    pipe.shutdown();
}

#[test]
fn passthrough_cancel_watchdog_never_clears_enc_idr_pending_while_in_flight_or_broken() {
    let PipelineHarness {
        mut pipe,
        tx,
        inv,
        fail_rebuild,
        ..
    } = make_pipeline(true);

    // 1) 首帧 passthrough_drop_until_idr == true 时拒绝撤销。
    assert!(pipe.has_mandatory_idr_pending());
    assert!(!pipe.cancel_watchdog_pending_idr());

    // 编出首帧 IDR 解除 passthrough_drop_until_idr。
    let first = send_and_drain_one(&mut pipe, &tx, 1_000);
    assert!(datagram_header(&first[0]).unwrap().is_idr());
    assert!(!pipe.has_mandatory_idr_pending());

    // 2) 模拟透传模式已有 IDR 在途（idr_in_flight.is_some()）且 enc_idr_pending 置位：
    //    cancel_watchdog_pending_idr() 必须返回 false 且严禁清除 enc_idr_pending。
    pipe.pending_idr = true;
    pipe.pending_idr_watchdog_only = true;
    pipe.idr_in_flight = Some(rc_types::FrameSeq(42));
    pipe.enc_idr_pending.store(true, Ordering::Release);
    assert!(pipe.has_mandatory_idr_pending());
    assert!(!pipe.cancel_watchdog_pending_idr());
    assert!(
        pipe.enc_idr_pending.load(Ordering::Acquire),
        "透传模式在途 IDR 期间绝不可清空 enc_idr_pending"
    );

    // 3) 无在途 IDR 且仅 watchdog 挂起时允许撤销并同步清 enc_idr_pending。
    pipe.idr_in_flight = None;
    assert!(pipe.cancel_watchdog_pending_idr());
    assert!(!pipe.pending_idr);
    assert!(!pipe.enc_idr_pending.load(Ordering::Acquire));

    // 4) 透传模式下 CapMsg::Invalidated 触发强制 IDR（host/mod.rs:709 arm_mandatory_idr），不可被撤销；
    //    让 rebuild() 返回可恢复失败，确保隔离命中 CapMsg::Invalidated 分支而非由 CapMsg::Rebuilt 兜底。
    fail_rebuild.store(true, Ordering::Release);
    pipe.request_idr_watchdog();
    assert!(!pipe.has_mandatory_idr_pending());
    *inv.lock().expect("inv") = Some(InvalidationReason::DisplayChanged);
    let deadline = Instant::now() + Duration::from_secs(3);
    while !pipe.has_mandatory_idr_pending() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for passthrough CapMsg::Invalidated"
        );
        let _ = pipe.tick(10_000).expect("tick");
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(pipe.is_waiting_passthrough_idr());
    assert!(!pipe.cancel_watchdog_pending_idr());

    pipe.shutdown();
}
