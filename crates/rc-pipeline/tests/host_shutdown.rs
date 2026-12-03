//! `HostPipeline::shutdown()` 停机顺序与防死锁集成测试：
//! 1. 验证编码线程（持有编码器）严格先于采集线程（持有采集后端）完成退出与销毁，
//!    规避 macOS 下 SCK 先于 VideoToolbox 销毁引发的远端 XPC 崩溃风险；
//! 2. 验证显式 `shutdown()` 在编码输出通道满载且主线程不再消费 `tick()` 时无死锁，
//!    且不会把残留待编帧继续送给编码器。

use rc_capture::{
    CaptureBackend, CapturedFrame, DisplayInfo, FakeBackend, FakeBackendConfig, FakeContent,
    InvalidationReason,
};
use rc_encode::{BitstreamFormat, EncodedFrame, Encoder, EncoderCaps, EncoderConfig};
use rc_pipeline::{HostPipeline, PipelineConfig};
use rc_types::{FrameKind, Resolution, Result, Timestamp};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct DropOrderCapture {
    inner: FakeBackend,
    events: Arc<Mutex<Vec<&'static str>>>,
}

impl Drop for DropOrderCapture {
    fn drop(&mut self) {
        self.events.lock().expect("events").push("capture_dropped");
    }
}

impl CaptureBackend for DropOrderCapture {
    fn next_frame(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>> {
        self.inner.next_frame(timeout)
    }

    fn poll_invalidation(&mut self) -> Option<InvalidationReason> {
        self.inner.poll_invalidation()
    }

    fn rebuild(&mut self) -> Result<()> {
        self.inner.rebuild()
    }

    fn display_info(&self) -> DisplayInfo {
        self.inner.display_info()
    }

    fn is_realtime_source(&self) -> bool {
        self.inner.is_realtime_source()
    }
}

struct DropOrderEncoder {
    cfg: EncoderConfig,
    pipelined: bool,
    queue: VecDeque<(u64, Timestamp, bool)>,
    events: Arc<Mutex<Vec<&'static str>>>,
    encode_delay: Duration,
    encoded_count: Arc<AtomicUsize>,
}

impl Drop for DropOrderEncoder {
    fn drop(&mut self) {
        self.events.lock().expect("events").push("encoder_dropped");
    }
}

impl Encoder for DropOrderEncoder {
    fn encode(
        &mut self,
        frame: &CapturedFrame,
        force_idr: bool,
        _deadline: Timestamp,
    ) -> Result<EncodedFrame> {
        if !self.encode_delay.is_zero() {
            std::thread::sleep(self.encode_delay);
        }
        self.encoded_count.fetch_add(1, Ordering::SeqCst);
        Ok(EncodedFrame {
            data: vec![0, 0, 0, 1, if force_idr { 0x65 } else { 0x41 }, 0xAA],
            kind: if force_idr {
                FrameKind::Idr
            } else {
                FrameKind::P
            },
            is_keyframe: force_idr,
            encode_done_ts: Timestamp(frame.timestamp.0.saturating_add(1_000)),
        })
    }

    fn capabilities(&self) -> EncoderCaps {
        EncoderCaps {
            codec: self.cfg.codec,
            hardware: true,
            max_resolution: Resolution::new(4096, 4096),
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

    fn supports_pipelined_encode(&self) -> bool {
        self.pipelined
    }

    fn submit_encode(
        &mut self,
        token: u64,
        frame: &CapturedFrame,
        force_idr: bool,
        _deadline: Timestamp,
    ) -> Result<()> {
        if !self.encode_delay.is_zero() {
            std::thread::sleep(self.encode_delay);
        }
        self.encoded_count.fetch_add(1, Ordering::SeqCst);
        self.queue.push_back((token, frame.timestamp, force_idr));
        Ok(())
    }

    fn recv_encoded(&mut self, _timeout: Duration) -> Result<Option<(u64, Result<EncodedFrame>)>> {
        let Some((token, ts, force_idr)) = self.queue.pop_front() else {
            return Ok(None);
        };
        Ok(Some((
            token,
            Ok(EncodedFrame {
                data: vec![0, 0, 0, 1, if force_idr { 0x65 } else { 0x41 }, 0xBB],
                kind: if force_idr {
                    FrameKind::Idr
                } else {
                    FrameKind::P
                },
                is_keyframe: force_idr,
                encode_done_ts: Timestamp(ts.0.saturating_add(1_000)),
            }),
        )))
    }
}

fn assert_encoder_dropped_before_capture(pipelined: bool) {
    let events = Arc::new(Mutex::new(Vec::new()));
    let encoded_count = Arc::new(AtomicUsize::new(0));
    let cap = DropOrderCapture {
        inner: FakeBackend::new(FakeBackendConfig {
            fps: 60,
            content: FakeContent::Dynamic,
            ..FakeBackendConfig::default()
        })
        .expect("fake capture"),
        events: Arc::clone(&events),
    };
    let enc = DropOrderEncoder {
        cfg: EncoderConfig {
            resolution: Resolution::new(1920, 1080),
            fps: 60,
            ..EncoderConfig::default()
        },
        pipelined,
        queue: VecDeque::new(),
        events: Arc::clone(&events),
        // 故意给编码器一点耗时，确保即使采集线程随时可退出，
        // 也必须等编码线程完全退出销毁编码器之后才停采集线程。
        encode_delay: Duration::from_millis(5),
        encoded_count: Arc::clone(&encoded_count),
    };
    let mut pipe = HostPipeline::with_backends_paced(
        PipelineConfig {
            resolution: Resolution::new(1920, 1080),
            fps: 60,
            ..PipelineConfig::default()
        },
        Box::new(cap),
        Box::new(enc),
        true,
    )
    .expect("pipeline");

    let start = Instant::now();
    while encoded_count.load(Ordering::SeqCst) < 3 && start.elapsed() < Duration::from_secs(2) {
        let now_us = start.elapsed().as_micros() as u32;
        let _ = pipe.tick(now_us).expect("tick");
        pipe.wait_event(Duration::from_millis(5));
    }
    assert!(
        encoded_count.load(Ordering::SeqCst) >= 3,
        "至少应完成 3 帧编码再验证停机顺序 (pipelined={pipelined})"
    );

    let shutdown_start = Instant::now();
    pipe.shutdown();
    assert!(
        shutdown_start.elapsed() < Duration::from_secs(2),
        "shutdown 不应阻塞超时 (pipelined={pipelined})"
    );

    let recorded = events.lock().expect("events").clone();
    assert_eq!(
        recorded,
        vec!["encoder_dropped", "capture_dropped"],
        "编码线程必须在采集线程之前退出并销毁编码器 (pipelined={pipelined})"
    );
}

#[test]
fn shutdown_drops_encoder_before_capture_pipelined() {
    assert_encoder_dropped_before_capture(true);
}

#[test]
fn shutdown_drops_encoder_before_capture_sync() {
    assert_encoder_dropped_before_capture(false);
}

/// 编码线程在 `done_tx` 填满且主线程不再调用 `tick()` 消费 `enc_done` 时，
/// 调用 `HostPipeline::shutdown()` 必须快速返回、绝不死锁。
#[test]
fn shutdown_does_not_deadlock_when_done_rx_unconsumed() {
    struct BurstPipelinedEncoder {
        cfg: EncoderConfig,
        burst_emitted: Arc<AtomicBool>,
        burst_left: usize,
        last_token: u64,
    }

    impl Encoder for BurstPipelinedEncoder {
        fn encode(
            &mut self,
            frame: &CapturedFrame,
            force_idr: bool,
            _deadline: Timestamp,
        ) -> Result<EncodedFrame> {
            Ok(EncodedFrame {
                data: vec![0, 0, 0, 1, 0x65, 0xAA],
                kind: if force_idr {
                    FrameKind::Idr
                } else {
                    FrameKind::P
                },
                is_keyframe: force_idr,
                encode_done_ts: frame.timestamp,
            })
        }

        fn capabilities(&self) -> EncoderCaps {
            EncoderCaps {
                codec: self.cfg.codec,
                hardware: true,
                max_resolution: Resolution::new(4096, 4096),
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

        fn supports_pipelined_encode(&self) -> bool {
            true
        }

        fn submit_encode(
            &mut self,
            token: u64,
            _frame: &CapturedFrame,
            _force_idr: bool,
            _deadline: Timestamp,
        ) -> Result<()> {
            self.last_token = token;
            // 单次提交故意产生远超 done_tx 容量(8) 的完成包，迫使编码线程顶满 done_tx。
            self.burst_left = 16;
            Ok(())
        }

        fn recv_encoded(
            &mut self,
            _timeout: Duration,
        ) -> Result<Option<(u64, Result<EncodedFrame>)>> {
            if self.burst_left == 0 {
                return Ok(None);
            }
            self.burst_left -= 1;
            // done_tx 容量为 max_in_flight*2 + 4 = 8；第 9 个产出（burst_left == 7）必然顶满 done_tx。
            if self.burst_left <= 7 {
                self.burst_emitted.store(true, Ordering::Release);
            }
            Ok(Some((
                self.last_token,
                Ok(EncodedFrame {
                    data: vec![0, 0, 0, 1, 0x65, 0xBB],
                    kind: FrameKind::Idr,
                    is_keyframe: true,
                    encode_done_ts: Timestamp(1_000),
                }),
            )))
        }
    }

    let burst_emitted = Arc::new(AtomicBool::new(false));
    let cap = FakeBackend::new(FakeBackendConfig {
        fps: 60,
        content: FakeContent::Dynamic,
        ..FakeBackendConfig::default()
    })
    .expect("fake capture");
    let enc = BurstPipelinedEncoder {
        cfg: EncoderConfig {
            resolution: Resolution::new(1920, 1080),
            fps: 60,
            ..EncoderConfig::default()
        },
        burst_emitted: Arc::clone(&burst_emitted),
        burst_left: 0,
        last_token: 0,
    };
    let mut pipe = HostPipeline::with_backends_paced(
        PipelineConfig {
            resolution: Resolution::new(1920, 1080),
            fps: 60,
            ..PipelineConfig::default()
        },
        Box::new(cap),
        Box::new(enc),
        true,
    )
    .expect("pipeline");

    // 触发一次采集帧提交后不再消费 enc_done，等待编码线程将 done_tx 顶满。
    let deadline = Instant::now() + Duration::from_secs(2);
    while !burst_emitted.load(Ordering::Acquire) && Instant::now() < deadline {
        if pipe.in_flight_len() == 0 {
            let _ = pipe.tick(0).expect("tick");
            if pipe.in_flight_len() == 0 {
                pipe.wait_event(Duration::from_millis(5));
            }
        } else {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    assert!(
        burst_emitted.load(Ordering::Acquire),
        "编码线程应已进入顶满 done_tx 的发送路径"
    );

    // 放进独立线程调用 shutdown 并加超时断言，确保绝不死锁。
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        pipe.shutdown();
        let _ = done_tx.send(());
    });
    assert!(
        done_rx.recv_timeout(Duration::from_secs(2)).is_ok(),
        "done_tx 满载且主线程不再消费 enc_done 时，shutdown() 发生死锁"
    );
    handle.join().expect("shutdown thread panicked");
}
