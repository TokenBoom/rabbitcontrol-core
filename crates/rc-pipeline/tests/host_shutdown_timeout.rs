//! `HostPipeline::shutdown_with_timeout()` 有界 join 集成测试：
//! 1. 正常快速停机时返回 `true`；
//! 2. 编码器 `Drop` 阻塞时在有界时间内返回 `false`，且采集线程仍正常停止并析构；
//! 3. 采集后端 `Drop` 阻塞时在编码线程正常退出后于有界时间内返回 `false`。

use rc_capture::{
    CaptureBackend, CapturedFrame, DisplayInfo, FakeBackend, FakeBackendConfig, FakeContent,
    InvalidationReason,
};
use rc_encode::{BitstreamFormat, EncodedFrame, Encoder, EncoderCaps, EncoderConfig};
use rc_pipeline::{HostPipeline, PipelineConfig};
use rc_types::{FrameKind, Resolution, Result, Timestamp};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

struct Barrier {
    released: Mutex<bool>,
    cvar: Condvar,
}

impl Barrier {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            released: Mutex::new(false),
            cvar: Condvar::new(),
        })
    }

    fn wait(&self) {
        let mut guard = self.released.lock().unwrap_or_else(|e| e.into_inner());
        while !*guard {
            guard = self.cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn release(&self) {
        let mut guard = self.released.lock().unwrap_or_else(|e| e.into_inner());
        *guard = true;
        self.cvar.notify_all();
    }
}

/// RAII 屏障释放守卫：即使测试中途 panic，也确保唤醒并回收被阻塞的 mock 线程。
struct BarrierReleaseGuard {
    barrier: Arc<Barrier>,
}

impl Drop for BarrierReleaseGuard {
    fn drop(&mut self) {
        self.barrier.release();
    }
}

struct MockCapture {
    inner: FakeBackend,
    drop_entered: Arc<AtomicBool>,
    drop_finished: Arc<AtomicBool>,
    drop_barrier: Option<Arc<Barrier>>,
}

impl Drop for MockCapture {
    fn drop(&mut self) {
        self.drop_entered.store(true, Ordering::Release);
        if let Some(barrier) = &self.drop_barrier {
            barrier.wait();
        }
        self.drop_finished.store(true, Ordering::Release);
    }
}

impl CaptureBackend for MockCapture {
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

struct MockEncoder {
    cfg: EncoderConfig,
    drop_entered: Arc<AtomicBool>,
    drop_finished: Arc<AtomicBool>,
    drop_barrier: Option<Arc<Barrier>>,
}

impl Drop for MockEncoder {
    fn drop(&mut self) {
        self.drop_entered.store(true, Ordering::Release);
        if let Some(barrier) = &self.drop_barrier {
            barrier.wait();
        }
        self.drop_finished.store(true, Ordering::Release);
    }
}

impl Encoder for MockEncoder {
    fn encode(
        &mut self,
        frame: &CapturedFrame,
        force_idr: bool,
        _deadline: Timestamp,
    ) -> Result<EncodedFrame> {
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
            hardware: false,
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
}

fn new_fake_capture() -> FakeBackend {
    FakeBackend::new(FakeBackendConfig {
        fps: 60,
        content: FakeContent::Dynamic,
        ..FakeBackendConfig::default()
    })
    .expect("fake capture")
}

fn new_pipeline_cfg() -> PipelineConfig {
    PipelineConfig {
        resolution: Resolution::new(1920, 1080),
        fps: 60,
        ..PipelineConfig::default()
    }
}

fn wait_until_true(flag: &AtomicBool, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while !flag.load(Ordering::Acquire) {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    true
}

#[test]
fn shutdown_with_timeout_returns_true_on_fast_exit() {
    let cap_dropped = Arc::new(AtomicBool::new(false));
    let enc_dropped = Arc::new(AtomicBool::new(false));
    let cap = MockCapture {
        inner: new_fake_capture(),
        drop_entered: Arc::new(AtomicBool::new(false)),
        drop_finished: Arc::clone(&cap_dropped),
        drop_barrier: None,
    };
    let enc = MockEncoder {
        cfg: EncoderConfig::default(),
        drop_entered: Arc::new(AtomicBool::new(false)),
        drop_finished: Arc::clone(&enc_dropped),
        drop_barrier: None,
    };
    let mut pipe =
        HostPipeline::with_backends_paced(new_pipeline_cfg(), Box::new(cap), Box::new(enc), true)
            .expect("pipeline");

    let _ = pipe.tick(0).expect("tick");
    let start = Instant::now();
    let joined = pipe.shutdown_with_timeout(Duration::from_millis(500));
    assert!(joined, "正常快速关闭时 shutdown_with_timeout 应返回 true");
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "正常关闭不应逼近超时上限: elapsed={:?}",
        start.elapsed()
    );
    assert!(enc_dropped.load(Ordering::Acquire), "编码器应已完成析构");
    assert!(cap_dropped.load(Ordering::Acquire), "采集后端应已完成析构");
}

#[test]
fn shutdown_with_timeout_detaches_hung_encoder_drop_and_stops_capture() {
    let enc_barrier = Barrier::new();
    let _release_guard = BarrierReleaseGuard {
        barrier: Arc::clone(&enc_barrier),
    };
    let enc_drop_entered = Arc::new(AtomicBool::new(false));
    let enc_drop_finished = Arc::new(AtomicBool::new(false));
    let cap_drop_finished = Arc::new(AtomicBool::new(false));

    let cap = MockCapture {
        inner: new_fake_capture(),
        drop_entered: Arc::new(AtomicBool::new(false)),
        drop_finished: Arc::clone(&cap_drop_finished),
        drop_barrier: None,
    };
    let enc = MockEncoder {
        cfg: EncoderConfig::default(),
        drop_entered: Arc::clone(&enc_drop_entered),
        drop_finished: Arc::clone(&enc_drop_finished),
        drop_barrier: Some(Arc::clone(&enc_barrier)),
    };
    let mut pipe =
        HostPipeline::with_backends_paced(new_pipeline_cfg(), Box::new(cap), Box::new(enc), true)
            .expect("pipeline");

    let _ = pipe.tick(0).expect("tick");
    let start = Instant::now();
    let joined = pipe.shutdown_with_timeout(Duration::from_millis(60));
    let elapsed = start.elapsed();

    assert!(
        !joined,
        "编码器 Drop 阻塞时 shutdown_with_timeout 应返回 false"
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "shutdown_with_timeout 必须在有界时间内返回，实际耗时 {elapsed:?}"
    );
    assert!(
        enc_drop_entered.load(Ordering::Acquire),
        "编码器应已进入 Drop 并阻塞在屏障处"
    );
    assert!(
        !enc_drop_finished.load(Ordering::Acquire),
        "唤醒屏障前编码器不应完成 Drop"
    );
    assert!(
        cap_drop_finished.load(Ordering::Acquire),
        "即使编码线程超时分离，采集线程仍必须被正常停止并析构"
    );

    // 唤醒屏障回收被分离的测试编码线程，不留孤儿阻塞线程。
    enc_barrier.release();
    assert!(
        wait_until_true(&enc_drop_finished, Duration::from_secs(1)),
        "释放屏障后编码线程应迅速完成析构并退出"
    );
}

#[test]
fn shutdown_with_timeout_detaches_hung_capture_drop_after_encoder_exits() {
    let cap_barrier = Barrier::new();
    let _release_guard = BarrierReleaseGuard {
        barrier: Arc::clone(&cap_barrier),
    };
    let enc_drop_finished = Arc::new(AtomicBool::new(false));
    let cap_drop_entered = Arc::new(AtomicBool::new(false));
    let cap_drop_finished = Arc::new(AtomicBool::new(false));

    let cap = MockCapture {
        inner: new_fake_capture(),
        drop_entered: Arc::clone(&cap_drop_entered),
        drop_finished: Arc::clone(&cap_drop_finished),
        drop_barrier: Some(Arc::clone(&cap_barrier)),
    };
    let enc = MockEncoder {
        cfg: EncoderConfig::default(),
        drop_entered: Arc::new(AtomicBool::new(false)),
        drop_finished: Arc::clone(&enc_drop_finished),
        drop_barrier: None,
    };
    let mut pipe =
        HostPipeline::with_backends_paced(new_pipeline_cfg(), Box::new(cap), Box::new(enc), true)
            .expect("pipeline");

    let _ = pipe.tick(0).expect("tick");
    let start = Instant::now();
    let joined = pipe.shutdown_with_timeout(Duration::from_millis(60));
    let elapsed = start.elapsed();

    assert!(
        !joined,
        "采集后端 Drop 阻塞时 shutdown_with_timeout 应返回 false"
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "shutdown_with_timeout 必须在有界时间内返回，实际耗时 {elapsed:?}"
    );
    assert!(
        enc_drop_finished.load(Ordering::Acquire),
        "编码线程应先正常退出并完成析构"
    );
    assert!(
        cap_drop_entered.load(Ordering::Acquire),
        "采集后端应已进入 Drop 并阻塞在屏障处"
    );
    assert!(
        !cap_drop_finished.load(Ordering::Acquire),
        "唤醒屏障前采集后端不应完成 Drop"
    );

    // 唤醒屏障回收被分离的测试采集线程，不留孤儿阻塞线程。
    cap_barrier.release();
    assert!(
        wait_until_true(&cap_drop_finished, Duration::from_secs(1)),
        "释放屏障后采集线程应迅速完成析构并退出"
    );
}
