use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use rc_capture::{CpuFrame, FrameTexture};
use rc_decode::{DecodeOutput, DecodeSubmitStatus, DecodedFrame, Decoder};
use rc_encode::Codec;
use rc_render::{FakeRenderer, FakeRendererConfig};
use rc_types::{Error, FrameKind, FrameSeq, PixelFormat, Result, Timestamp};

use super::{ControllerExecMode, ControllerPipeline};
use crate::PipelineConfig;

#[derive(Default)]
struct PermitState {
    submitted: VecDeque<u64>,
    ready_tokens: VecDeque<(u64, Result<DecodeOutput>)>,
    submitted_count: usize,
    next_submit_override: Option<SubmitOverride>,
}

enum SubmitOverride {
    NeedKeyframe,
    NonFatalErr,
}

struct PermitPipelinedDecoder {
    state: Arc<(Mutex<PermitState>, Condvar)>,
}

fn dummy_frame(ts: Timestamp) -> DecodeOutput {
    DecodeOutput::Frame(DecodedFrame {
        texture: FrameTexture::Cpu(CpuFrame {
            width: 4,
            height: 4,
            stride: 16,
            data: vec![0u8; 64],
            format: PixelFormat::Bgra8,
        }),
        decode_done_ts: ts,
        width: 4,
        height: 4,
    })
}

impl Decoder for PermitPipelinedDecoder {
    fn decode(
        &mut self,
        _data: &[u8],
        _kind: FrameKind,
        deadline_ts: Timestamp,
    ) -> Result<DecodeOutput> {
        Ok(dummy_frame(deadline_ts))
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
        let (lock, cv) = &*self.state;
        let mut st = lock.lock().unwrap();
        if let Some(ov) = st.next_submit_override.take() {
            cv.notify_all();
            return match ov {
                SubmitOverride::NeedKeyframe => Ok(DecodeSubmitStatus::NeedKeyframe),
                SubmitOverride::NonFatalErr => Err(Error::Timeout(Duration::from_millis(5))),
            };
        }
        st.submitted.push_back(token);
        st.submitted_count += 1;
        cv.notify_all();
        Ok(DecodeSubmitStatus::Submitted)
    }

    fn recv_decoded(&mut self, timeout: Duration) -> Result<Option<(u64, Result<DecodeOutput>)>> {
        let (lock, cv) = &*self.state;
        let mut st = lock.lock().unwrap();
        if let Some(item) = st.ready_tokens.pop_front() {
            return Ok(Some(item));
        }
        if timeout.is_zero() {
            return Ok(None);
        }
        let (mut st, _) = cv.wait_timeout(st, timeout).unwrap();
        Ok(st.ready_tokens.pop_front())
    }

    fn in_flight_count(&self) -> usize {
        let (lock, _) = &*self.state;
        let st = lock.lock().unwrap();
        st.submitted.len() + st.ready_tokens.len()
    }

    fn needs_keyframe(&self) -> bool {
        false
    }

    fn flush(&mut self) -> Result<()> {
        let (lock, cv) = &*self.state;
        let mut st = lock.lock().unwrap();
        st.submitted.clear();
        st.ready_tokens.clear();
        cv.notify_all();
        Ok(())
    }
}

fn wait_submitted(state: &(Mutex<PermitState>, Condvar), target: usize) {
    let (lock, cv) = state;
    let mut st = lock.lock().unwrap();
    let dl = Instant::now() + Duration::from_secs(1);
    while st.submitted_count < target && Instant::now() < dl {
        let (next, _) = cv.wait_timeout(st, Duration::from_millis(10)).unwrap();
        st = next;
    }
    assert!(
        st.submitted_count >= target,
        "timed out waiting for submitted_count >= {target}, got {}",
        st.submitted_count
    );
}

fn release_one(state: &(Mutex<PermitState>, Condvar)) {
    let (lock, cv) = state;
    let mut st = lock.lock().unwrap();
    let tok = st.submitted.pop_front().expect("submitted token");
    st.ready_tokens
        .push_back((tok, Ok(dummy_frame(Timestamp(tok as u32 * 8_000)))));
    cv.notify_all();
}

fn push_frame_with_codec(
    ctrl: &mut ControllerPipeline,
    seq: u64,
    kind: FrameKind,
    codec: Codec,
    now_us: u32,
) {
    let flags = rc_proto::HeaderFlags::default().with_codec(codec);
    let pkts = rc_proto::split_frame_with_flags(
        FrameSeq(seq),
        kind,
        flags,
        Timestamp(now_us),
        Timestamp(now_us),
        0,
        &[0x65u8; 32],
        1200,
    );
    ctrl.push_datagram(&pkts[0], now_us).expect("push_datagram");
}

fn idr_in_flight_count(ctrl: &ControllerPipeline) -> usize {
    match &ctrl.mode {
        ControllerExecMode::Async { idr_in_flight, .. } => idr_in_flight.load(Ordering::Acquire),
        ControllerExecMode::Sync { .. } => 0,
    }
}

#[test]
fn high_fps_idr_cushion_absorbs_burst_avoids_cliff_drop_and_snaps_back_deterministically() {
    let state = Arc::new((Mutex::new(PermitState::default()), Condvar::new()));
    let dec = PermitPipelinedDecoder {
        state: Arc::clone(&state),
    };
    let ren = FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer");
    let cfg = PipelineConfig {
        fps: 120,
        async_decode: true,
        ..PipelineConfig::default()
    };
    let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(ren))
        .expect("controller init");

    // 1) IDR(1) + P(2) 进入硬件 2-deep 在途（idr_in_flight == 1）
    push_frame_with_codec(&mut ctrl, 1, FrameKind::Idr, Codec::H264, 10_000);
    push_frame_with_codec(&mut ctrl, 2, FrameKind::P, Codec::H264, 18_333);
    wait_submitted(&state, 2);
    assert_eq!(idr_in_flight_count(&ctrl), 1);

    // 2) IDR 仍在解码期间，连续到达 6 帧 P 帧 (3..=8)：+2 恢复缓冲 (6/8) 全部吸收，0 q_drop！
    for seq in 3u64..=8 {
        push_frame_with_codec(
            &mut ctrl,
            seq,
            FrameKind::P,
            Codec::H264,
            18_333 + (seq as u32 - 2) * 8_333,
        );
    }
    assert_eq!(ctrl.diag_snapshot().async_queue_dropped_p, 0);

    // 3) 释放 IDR(1) 出队 -> 队列仍有 5 帧 + 2 在途 = 7 帧。8.33ms 后到来 P(9)：
    //    有界排空尾窗 (<80ms) 防悬崖跌落，0 q_drop！
    release_one(&state);
    wait_submitted(&state, 3);
    assert_eq!(idr_in_flight_count(&ctrl), 0);
    push_frame_with_codec(&mut ctrl, 9, FrameKind::P, Codec::H264, 76_666);
    assert_eq!(ctrl.diag_snapshot().async_queue_dropped_p, 0);

    // 4) 推进注入时钟超过 80ms 尾窗上限 -> 尾窗过期强制收口回 (4, 6) 并触发 q_drop！
    release_one(&state);
    wait_submitted(&state, 4);
    push_frame_with_codec(&mut ctrl, 10, FrameKind::P, Codec::H264, 200_000);
    assert_eq!(ctrl.diag_snapshot().async_queue_dropped_p, 1);

    // 5) 排空所有帧 (seq 1..=9)
    for next_expected in 5usize..=9 {
        release_one(&state);
        wait_submitted(&state, next_expected);
    }
    release_one(&state);
    release_one(&state);
    let dl = Instant::now() + Duration::from_secs(1);
    while ctrl.displayed() < 9 && Instant::now() < dl {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(ctrl.displayed(), 9);

    // 6) 验证自然排空回 <= 4 后立即收口回稳态 (4, 6)，无需等待 80ms
    push_frame_with_codec(&mut ctrl, 11, FrameKind::Idr, Codec::H264, 210_000);
    wait_submitted(&state, 10);
    release_one(&state);
    let dl_idr = Instant::now() + Duration::from_secs(1);
    while ctrl.displayed() < 10 && Instant::now() < dl_idr {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(ctrl.displayed(), 10);
    push_frame_with_codec(&mut ctrl, 12, FrameKind::P, Codec::H264, 218_333);
    push_frame_with_codec(&mut ctrl, 13, FrameKind::P, Codec::H264, 226_666);
    wait_submitted(&state, 12);
    for seq in 14u64..=17 {
        push_frame_with_codec(
            &mut ctrl,
            seq,
            FrameKind::P,
            Codec::H264,
            226_666 + (seq as u32 - 13) * 8_333,
        );
    }
    assert_eq!(ctrl.diag_snapshot().async_queue_dropped_p, 1);
    push_frame_with_codec(&mut ctrl, 18, FrameKind::P, Codec::H264, 268_333);
    assert_eq!(
        ctrl.diag_snapshot().async_queue_dropped_p,
        2,
        "after draining <= 4, cap must immediately snap back to (4, 6) without waiting 80ms"
    );

    // 7) 排空后验证 NeedKeyframe 与非致命 Err 均严格归零 idr_in_flight，绝不泄漏
    for next_expected in 13usize..=16 {
        release_one(&state);
        wait_submitted(&state, next_expected);
    }
    release_one(&state);
    release_one(&state);
    let dl_drain2 = Instant::now() + Duration::from_secs(1);
    while ctrl.displayed() < 16 && Instant::now() < dl_drain2 {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(ctrl.displayed(), 16);

    // 7a) NeedKeyframe
    {
        let (lock, _) = &*state;
        lock.lock().unwrap().next_submit_override = Some(SubmitOverride::NeedKeyframe);
    }
    push_frame_with_codec(&mut ctrl, 19, FrameKind::Idr, Codec::H264, 300_000);
    let dl_kf = Instant::now() + Duration::from_secs(1);
    let mut saw_kf = false;
    while Instant::now() < dl_kf {
        if ctrl.take_keyframe_request() {
            saw_kf = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(saw_kf, "NeedKeyframe must raise take_keyframe_request()");
    assert_eq!(
        idr_in_flight_count(&ctrl),
        0,
        "NeedKeyframe on submit_decode must never leak idr_in_flight"
    );

    // 7b) 非致命 Err
    let err_before = ctrl.hard_decode_errors();
    {
        let (lock, _) = &*state;
        lock.lock().unwrap().next_submit_override = Some(SubmitOverride::NonFatalErr);
    }
    push_frame_with_codec(&mut ctrl, 20, FrameKind::Idr, Codec::H264, 310_000);
    let dl_err = Instant::now() + Duration::from_secs(1);
    while Instant::now() < dl_err {
        let _ = ctrl.take_keyframe_request();
        if ctrl.hard_decode_errors() > err_before {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        ctrl.hard_decode_errors() > err_before,
        "non-fatal submit Err must increment hard_decode_errors"
    );
    assert!(
        !ctrl.has_fatal_error(),
        "non-fatal Timeout error must keep decode worker alive"
    );
    assert_eq!(
        idr_in_flight_count(&ctrl),
        0,
        "non-fatal Err on submit_decode must never leak idr_in_flight"
    );

    ctrl.shutdown();
}

#[test]
fn idr_cushion_expires_on_u32_clock_wrap_and_clears_on_fps_downgrade_to_60() {
    let state = Arc::new((Mutex::new(PermitState::default()), Condvar::new()));
    let dec = PermitPipelinedDecoder {
        state: Arc::clone(&state),
    };
    let ren = FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer");
    let cfg = PipelineConfig {
        fps: 120,
        async_decode: true,
        ..PipelineConfig::default()
    };
    let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(ren))
        .expect("controller init");

    // 1) 激活 120fps IDR 缓冲（since_us = 100_000），排满 6+2=8 帧
    push_frame_with_codec(&mut ctrl, 1, FrameKind::Idr, Codec::H264, 100_000);
    push_frame_with_codec(&mut ctrl, 2, FrameKind::P, Codec::H264, 108_333);
    wait_submitted(&state, 2);
    for seq in 3u64..=8 {
        push_frame_with_codec(
            &mut ctrl,
            seq,
            FrameKind::P,
            Codec::H264,
            108_333 + (seq as u32 - 2) * 8_333,
        );
    }
    assert_eq!(ctrl.diag_snapshot().async_queue_dropped_p, 0);

    // 释放 IDR(1) 后队列仍余 5+2=7 帧；传入回拨时间戳 now_us=5_000 < since_us -> 立即判定过期收口回 (4, 6)！
    release_one(&state);
    wait_submitted(&state, 3);
    push_frame_with_codec(&mut ctrl, 9, FrameKind::P, Codec::H264, 5_000);
    assert_eq!(
        ctrl.diag_snapshot().async_queue_dropped_p,
        1,
        "u32 clock wrap/reset (now_us < since_us) must immediately expire tail window back to (4, 6)"
    );

    // 排空队列
    for next_expected in 4usize..=8 {
        release_one(&state);
        wait_submitted(&state, next_expected);
    }
    release_one(&state);
    release_one(&state);
    let dl = Instant::now() + Duration::from_secs(1);
    while ctrl.displayed() < 8 && Instant::now() < dl {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(ctrl.displayed(), 8);

    // 2) 重新注入 IDR 置位 idr_burst_cushion_since_us，随后降帧至 60fps -> 必须清零尾窗并严格保持 (2, 4) 上限
    push_frame_with_codec(&mut ctrl, 10, FrameKind::Idr, Codec::H264, 200_000);
    wait_submitted(&state, 9);
    assert!(ctrl.idr_burst_cushion_since_us.is_some());
    ctrl.update_stream_fps(60);
    assert!(
        ctrl.idr_burst_cushion_since_us.is_none(),
        "downgrading fps below 90 must immediately clear stale idr_burst_cushion_since_us"
    );

    // 在 60fps 下（即便仍有 IDR 在途），队列严格受限于 (2, 4)：在途 2 帧 + 排队 2 帧 = 4 帧，第 5 帧必触发 q_drop
    push_frame_with_codec(&mut ctrl, 11, FrameKind::P, Codec::H264, 216_666);
    wait_submitted(&state, 10);
    push_frame_with_codec(&mut ctrl, 12, FrameKind::P, Codec::H264, 233_333);
    push_frame_with_codec(&mut ctrl, 13, FrameKind::P, Codec::H264, 250_000);
    assert_eq!(ctrl.diag_snapshot().async_queue_dropped_p, 1);
    push_frame_with_codec(&mut ctrl, 14, FrameKind::P, Codec::H264, 266_666);
    assert_eq!(
        ctrl.diag_snapshot().async_queue_dropped_p,
        2,
        "60fps must strictly preserve (2, 4) cap even with IDR in flight"
    );

    for next_expected in 11usize..=12 {
        release_one(&state);
        wait_submitted(&state, next_expected);
    }
    release_one(&state);
    release_one(&state);
    ctrl.shutdown();
}

#[test]
fn codec_swap_drain_preserves_held_idr_in_flight_until_swap_completes() {
    use rc_render::Renderer;

    struct GatedRenderer {
        inner: FakeRenderer,
        block_first_present: Arc<(Mutex<(bool, bool)>, Condvar)>,
    }

    impl Renderer for GatedRenderer {
        fn present(&mut self, frame: DecodedFrame) -> Result<Timestamp> {
            {
                let (lock, cv) = &*self.block_first_present;
                let mut st = lock.lock().unwrap();
                if st.0 {
                    st.1 = true;
                    cv.notify_all();
                    while st.0 {
                        st = cv.wait(st).unwrap();
                    }
                }
            }
            self.inner.present(frame)
        }
        fn resize(&mut self, size: (u32, u32)) -> Result<()> {
            self.inner.resize(size)
        }
        fn set_vsync(&mut self, enabled: bool) {
            self.inner.set_vsync(enabled)
        }
        fn set_cursor(&mut self, pos: (i32, i32), visible: bool) {
            self.inner.set_cursor(pos, visible)
        }
    }

    let old_state = Arc::new((Mutex::new(PermitState::default()), Condvar::new()));
    let new_state = Arc::new((Mutex::new(PermitState::default()), Condvar::new()));
    let swap_factory_called = Arc::new((Mutex::new(false), Condvar::new()));
    let present_gate = Arc::new((Mutex::new((false, false)), Condvar::new()));

    let old_dec = PermitPipelinedDecoder {
        state: Arc::clone(&old_state),
    };
    let ren = GatedRenderer {
        inner: FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer"),
        block_first_present: Arc::clone(&present_gate),
    };
    let cfg = PipelineConfig {
        fps: 120,
        codec: Codec::H264,
        async_decode: true,
        ..PipelineConfig::default()
    };
    let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(old_dec), Box::new(ren))
        .expect("controller init");

    let new_state_f = Arc::clone(&new_state);
    let swap_called_f = Arc::clone(&swap_factory_called);
    ctrl.set_decoder_swap_factory(Arc::new(move |_cfg| {
        let (lock, cv) = &*swap_called_f;
        *lock.lock().unwrap() = true;
        cv.notify_all();
        Ok(Box::new(PermitPipelinedDecoder {
            state: Arc::clone(&new_state_f),
        }))
    }));

    // 1) 旧 H.264 解码器里放 1 帧 P(1) 处于在途阻塞态（idr_in_flight == 0）
    push_frame_with_codec(&mut ctrl, 1, FrameKind::P, Codec::H264, 10_000);
    wait_submitted(&old_state, 1);
    assert_eq!(idr_in_flight_count(&ctrl), 0);

    // 2) 开启 present 拦截门并送入 HEVC IDR(2) 触发 codec_swap -> drain_pipelined_in_flight 排空旧 P(1)
    {
        let (lock, _) = &*present_gate;
        lock.lock().unwrap().0 = true;
    }
    push_frame_with_codec(&mut ctrl, 2, FrameKind::Idr, Codec::Hevc, 20_000);
    {
        let (lock, cv) = &*swap_factory_called;
        let mut called = lock.lock().unwrap();
        let dl = Instant::now() + Duration::from_secs(1);
        while !*called && Instant::now() < dl {
            let (next, _) = cv.wait_timeout(called, Duration::from_millis(10)).unwrap();
            called = next;
        }
        assert!(*called, "codec swap factory must be invoked for HEVC IDR");
    }

    // 3) 释放旧解码器 P(1) -> drain_pipelined_in_flight 执行 take_in_flight_meta 弹出 P(1) 并调用
    //    counters.sync([], 1, held_idr)，随后进入 renderer.present(P(1)) 被门控暂停：
    //    此时尚未把 HEVC IDR(2) 提交给新解码器，直接验证 take_in_flight_meta 保留了 held_idr == 1（修复 M6B）！
    release_one(&old_state);
    {
        let (lock, cv) = &*present_gate;
        let mut st = lock.lock().unwrap();
        let dl = Instant::now() + Duration::from_secs(1);
        while !st.1 && Instant::now() < dl {
            let (next, _) = cv.wait_timeout(st, Duration::from_millis(10)).unwrap();
            st = next;
        }
        assert!(
            st.1,
            "worker must enter renderer.present(P1) right after take_in_flight_meta"
        );
    }
    assert_eq!(
        idr_in_flight_count(&ctrl),
        1,
        "take_in_flight_meta inside drain_pipelined_in_flight must preserve held_idr == 1"
    );

    // 4) 放行 P(1) present -> 排空结束、热切完成 -> HEVC IDR(2) 提交到新解码器 -> 仍维持 idr_in_flight == 1
    {
        let (lock, cv) = &*present_gate;
        lock.lock().unwrap().0 = false;
        cv.notify_all();
    }
    wait_submitted(&new_state, 1);
    assert_eq!(idr_in_flight_count(&ctrl), 1);

    // 5) 释放新解码器 HEVC IDR(2) -> 上屏后 idr_in_flight 严格归 0 无泄漏
    release_one(&new_state);
    let dl = Instant::now() + Duration::from_secs(1);
    while ctrl.displayed() < 2 && Instant::now() < dl {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(ctrl.displayed(), 2);
    assert_eq!(
        idr_in_flight_count(&ctrl),
        0,
        "idr_in_flight must return strictly to 0 after swapped IDR completes"
    );

    ctrl.shutdown();
}

/// 1-deep 阻塞解码桩（`supports_pipelined_decode() == false`），用于确定性锁定 `cur_in_flight == 1`，
/// 精确复现 Apple Silicon 冷唤醒首帧耗时 35–45ms 期间无法弹出第 2 帧的实机场景。
struct GatedOneDeepDecoder {
    gate: Arc<(Mutex<(bool, usize)>, Condvar)>,
}

impl Decoder for GatedOneDeepDecoder {
    fn decode(
        &mut self,
        _data: &[u8],
        _kind: FrameKind,
        deadline_ts: Timestamp,
    ) -> Result<DecodeOutput> {
        let (lock, cv) = &*self.gate;
        let mut st = lock.lock().unwrap();
        st.1 += 1;
        cv.notify_all();
        while st.0 {
            st = cv.wait(st).unwrap();
        }
        Ok(dummy_frame(deadline_ts))
    }

    fn needs_keyframe(&self) -> bool {
        false
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

fn wait_gate_entered(gate: &(Mutex<(bool, usize)>, Condvar), target: usize) {
    let (lock, cv) = gate;
    let mut st = lock.lock().unwrap();
    let dl = Instant::now() + Duration::from_secs(1);
    while st.1 < target && Instant::now() < dl {
        let (next, _) = cv.wait_timeout(st, Duration::from_millis(10)).unwrap();
        st = next;
    }
    assert!(
        st.1 >= target,
        "timed out waiting for gate entered >= {target}, got {}",
        st.1
    );
}

#[test]
fn high_fps_idle_wake_cushion_absorbs_one_deep_micro_burst_and_snaps_back() {
    let gate = Arc::new((Mutex::new((false, 0usize)), Condvar::new()));
    let dec = GatedOneDeepDecoder {
        gate: Arc::clone(&gate),
    };
    let ren = FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer");
    let cfg = PipelineConfig {
        fps: 120,
        async_decode: true,
        ..PipelineConfig::default()
    };
    let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(ren))
        .expect("controller init");

    // 1) 先送 IDR(1) 并彻底排空（此时 idr_burst_cushion_since_us 仍为 Some(10_000)）。
    push_frame_with_codec(&mut ctrl, 1, FrameKind::Idr, Codec::H264, 10_000);
    let dl = Instant::now() + Duration::from_secs(1);
    while ctrl.displayed() < 1 && Instant::now() < dl {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(ctrl.displayed(), 1);
    assert!(ctrl.idr_burst_cushion_since_us.is_some());

    // 2) 开启 1-deep 解码阻断门，推进虚拟时钟 +300ms（>= 250ms 静默）：
    //    验证过期后的 idr_burst_cushion_since_us 清空并自然回落至 idle_wake_cushion_since_us！
    {
        let (lock, _) = &*gate;
        lock.lock().unwrap().0 = true;
    }
    let wake_t0 = 310_000u32;
    push_frame_with_codec(&mut ctrl, 2, FrameKind::P, Codec::H264, wake_t0);
    wait_gate_entered(&gate, 2);
    assert_eq!(ctrl.idr_burst_cushion_since_us, None);
    assert_eq!(ctrl.idle_wake_cushion_since_us, Some(wake_t0));

    // 3) P(2) 卡在 1-deep 解码中（cur_in_flight == 1），连续送入 P(3)..=P(8)（guard.len() 依次达 5 与 6）：
    //    80ms 冷唤醒缓冲全部吸收，0 q_drop，参考链不断！
    let mut peak_queue_len = 0usize;
    let mut peak_in_flight = 0usize;
    let mut peak_queue_bytes = 0usize;
    for seq in 3u64..=8 {
        push_frame_with_codec(
            &mut ctrl,
            seq,
            FrameKind::P,
            Codec::H264,
            wake_t0 + (seq as u32 - 2) * 8_333,
        );
        if let ControllerExecMode::Async {
            slot,
            in_flight_len,
            ..
        } = &ctrl.mode
        {
            let (lock, _) = &**slot;
            let q = lock.lock().unwrap();
            peak_queue_len = peak_queue_len.max(q.len());
            peak_in_flight = peak_in_flight.max(in_flight_len.load(Ordering::Acquire));
            peak_queue_bytes =
                peak_queue_bytes.max(q.iter().map(|f| f.payload_all.len()).sum::<usize>());
        }
    }
    assert_eq!(peak_queue_len, 6);
    assert_eq!(peak_in_flight, 1);
    assert_eq!(ctrl.diag_snapshot().async_queue_dropped_p, 0);
    assert!(!ctrl.async_chain_broken);

    // 4) 第 8 帧（P(9)，guard.len() == 6）超出 (6, 8) -> 触发 q_drop == 1 并立刻清空 idle_wake_cushion_since_us。
    push_frame_with_codec(&mut ctrl, 9, FrameKind::P, Codec::H264, wake_t0 + 58_331);
    assert_eq!(ctrl.diag_snapshot().async_queue_dropped_p, 1);
    assert!(ctrl.async_chain_broken);
    assert_eq!(ctrl.idle_wake_cushion_since_us, None);

    // 5) 保持解码门锁定先送新 IDR(10)，确定性验证冲刷待解旧 P(3..=8) 进 Outcome::DroppedStale
    //    （idr_flush_stale == 6 且 q_drop 增量 == 0），随后放行解码门并验证稳态连发绝不武装冷唤醒缓冲。
    let dropped_before_idr = ctrl.diag_snapshot().async_queue_dropped_p;
    push_frame_with_codec(&mut ctrl, 10, FrameKind::Idr, Codec::H264, wake_t0 + 66_664);
    let idr_flush_q_drop = ctrl
        .diag_snapshot()
        .async_queue_dropped_p
        .saturating_sub(dropped_before_idr);
    let idr_flush_stale = (3u64..=8)
        .filter(|&seq| {
            ctrl.trace().get(FrameSeq(seq)).and_then(|f| f.outcome())
                == Some(rc_trace::Outcome::DroppedStale)
        })
        .count();
    assert_eq!(peak_queue_bytes, 6 * 32);
    assert_eq!(idr_flush_stale, 6);
    assert_eq!(idr_flush_q_drop, 0);
    eprintln!(
        "[R1.1_METRICS] peak_queue_len={peak_queue_len} peak_in_flight={peak_in_flight} peak_queue_bytes={peak_queue_bytes} burst6_q_drop=0 overcap_q_drop=1 idr_flush_stale={idr_flush_stale} idr_flush_q_drop={idr_flush_q_drop}"
    );
    {
        let (lock, cv) = &*gate;
        lock.lock().unwrap().0 = false;
        cv.notify_all();
    }
    let dl2 = Instant::now() + Duration::from_secs(1);
    while ctrl.displayed() < 3 && Instant::now() < dl2 {
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(!ctrl.async_chain_broken);

    // 彻底排空所有帧后紧接着以 8_333us 稳态步进送 P(11) -> 绝不武装 idle_wake_cushion_since_us。
    let dl3 = Instant::now() + Duration::from_secs(1);
    while {
        match &ctrl.mode {
            ControllerExecMode::Async {
                slot,
                in_flight_len,
                ..
            } => {
                let (lock, _) = &**slot;
                !lock.lock().unwrap().is_empty() || in_flight_len.load(Ordering::Acquire) > 0
            }
            ControllerExecMode::Sync { .. } => false,
        }
    } && Instant::now() < dl3
    {
        std::thread::sleep(Duration::from_millis(2));
    }
    push_frame_with_codec(&mut ctrl, 11, FrameKind::P, Codec::H264, wake_t0 + 74_997);
    assert_eq!(
        ctrl.idle_wake_cushion_since_us, None,
        "steady-state gap (8.33ms < 250ms) must never arm idle_wake_cushion_since_us"
    );

    ctrl.shutdown();
}

#[test]
fn high_fps_idle_wake_cushion_survives_cold_present_zero_in_flight_and_expires_deterministically() {
    use rc_render::Renderer;

    struct BlockOnPresentRenderer {
        inner: FakeRenderer,
        gate: Arc<(Mutex<(bool, bool)>, Condvar)>,
    }

    impl Renderer for BlockOnPresentRenderer {
        fn present(&mut self, frame: DecodedFrame) -> Result<Timestamp> {
            {
                let (lock, cv) = &*self.gate;
                let mut st = lock.lock().unwrap();
                if st.0 {
                    st.1 = true;
                    cv.notify_all();
                    while st.0 {
                        st = cv.wait(st).unwrap();
                    }
                }
            }
            self.inner.present(frame)
        }
        fn resize(&mut self, size: (u32, u32)) -> Result<()> {
            self.inner.resize(size)
        }
        fn set_vsync(&mut self, enabled: bool) {
            self.inner.set_vsync(enabled)
        }
        fn set_cursor(&mut self, pos: (i32, i32), visible: bool) {
            self.inner.set_cursor(pos, visible)
        }
    }

    let state = Arc::new((Mutex::new(PermitState::default()), Condvar::new()));
    let present_gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let dec = PermitPipelinedDecoder {
        state: Arc::clone(&state),
    };
    let ren = BlockOnPresentRenderer {
        inner: FakeRenderer::new(FakeRendererConfig::default()).expect("fake renderer"),
        gate: Arc::clone(&present_gate),
    };
    let cfg = PipelineConfig {
        fps: 120,
        async_decode: true,
        ..PipelineConfig::default()
    };
    let mut ctrl = ControllerPipeline::with_backends(cfg, Box::new(dec), Box::new(ren))
        .expect("controller init");

    // 1) 送 IDR(1) 并彻底排空。
    push_frame_with_codec(&mut ctrl, 1, FrameKind::Idr, Codec::H264, 10_000);
    wait_submitted(&state, 1);
    release_one(&state);
    let dl = Instant::now() + Duration::from_secs(1);
    while ctrl.displayed() < 1 && Instant::now() < dl {
        std::thread::sleep(Duration::from_millis(2));
    }

    // 2) 开启 present 阻断门，推进 +300ms 静默送 P(2) 并立刻 release 解码：
    //    async_worker 会先调用 take_in_flight_meta 把 in_flight_len 归 0，随后阻塞在 present(P(2))！
    {
        let (lock, _) = &*present_gate;
        lock.lock().unwrap().0 = true;
    }
    let wake_t0 = 310_000u32;
    push_frame_with_codec(&mut ctrl, 2, FrameKind::P, Codec::H264, wake_t0);
    wait_submitted(&state, 2);
    release_one(&state);
    {
        let (lock, cv) = &*present_gate;
        let mut st = lock.lock().unwrap();
        let dl_p = Instant::now() + Duration::from_secs(1);
        while !st.1 && Instant::now() < dl_p {
            let (next, _) = cv.wait_timeout(st, Duration::from_millis(10)).unwrap();
            st = next;
        }
        assert!(st.1, "worker must block inside renderer.present(P(2))");
    }
    assert_eq!(ctrl.idle_wake_cushion_since_us, Some(wake_t0));

    // 3) 此时 guard.is_empty() && in_flight_len == 0，但 worker 仍卡在冷 present(P(2)) 中：
    //    8.33ms 后连续抵达 P(3)..=P(8)（6 帧全入 guard），idle_wake_cushion_since_us 绝不可提前撤防！
    for seq in 3u64..=8 {
        push_frame_with_codec(
            &mut ctrl,
            seq,
            FrameKind::P,
            Codec::H264,
            wake_t0 + (seq as u32 - 2) * 8_333,
        );
    }
    assert_eq!(
        ctrl.diag_snapshot().async_queue_dropped_p,
        0,
        "B-1: idle_wake_cushion must not clear prematurely when in_flight_len==0 during cold present()"
    );
    assert_eq!(ctrl.idle_wake_cushion_since_us, Some(wake_t0));

    // 4) 推进虚拟时钟超过 80ms 上限（+90ms）-> 硬收口回 (4, 6)，新 P(9) 必触发 q_drop == 1 且清空缓冲。
    push_frame_with_codec(&mut ctrl, 9, FrameKind::P, Codec::H264, wake_t0 + 90_000);
    assert_eq!(ctrl.diag_snapshot().async_queue_dropped_p, 1);
    assert_eq!(ctrl.idle_wake_cushion_since_us, None);

    // 5) 保持 present 门锁定先推 IDR(10) 确定性冲刷 P(3..=8)，再放行 present 门，
    //    杜绝后台线程在并行负载下抢先提交 P(3) 占掉 submitted_count == 3 的测试竞态；
    //    随后验证时钟回拨与 fps 降档至 60 均立刻清空 idle_wake_cushion_since_us。
    push_frame_with_codec(
        &mut ctrl,
        10,
        FrameKind::Idr,
        Codec::H264,
        wake_t0 + 100_000,
    );
    {
        let (lock, cv) = &*present_gate;
        lock.lock().unwrap().0 = false;
        cv.notify_all();
    }
    wait_submitted(&state, 3);
    release_one(&state);
    let dl_d = Instant::now() + Duration::from_secs(1);
    while ctrl.displayed() < 3 && Instant::now() < dl_d {
        std::thread::sleep(Duration::from_millis(2));
    }

    // 再次冷唤醒后测试时钟回拨收口。
    let wake_t1 = wake_t0 + 400_000;
    push_frame_with_codec(&mut ctrl, 11, FrameKind::P, Codec::H264, wake_t1);
    wait_submitted(&state, 4);
    assert_eq!(ctrl.idle_wake_cushion_since_us, Some(wake_t1));
    // 传入回拨时间戳 < wake_t1 -> 立即收口清空。
    push_frame_with_codec(&mut ctrl, 12, FrameKind::P, Codec::H264, wake_t1 - 5_000);
    assert_eq!(ctrl.idle_wake_cushion_since_us, None);
    release_one(&state);
    wait_submitted(&state, 5);
    release_one(&state);
    let dl_d2 = Instant::now() + Duration::from_secs(1);
    while ctrl.displayed() < 5 && Instant::now() < dl_d2 {
        std::thread::sleep(Duration::from_millis(2));
    }

    // 再次冷唤醒后降频至 60fps -> 立即清空并严格保持 (2, 4)。
    let wake_t2 = wake_t1 + 400_000;
    push_frame_with_codec(&mut ctrl, 13, FrameKind::P, Codec::H264, wake_t2);
    wait_submitted(&state, 6);
    assert_eq!(ctrl.idle_wake_cushion_since_us, Some(wake_t2));
    ctrl.update_stream_fps(60);
    assert_eq!(ctrl.idle_wake_cushion_since_us, None);
    release_one(&state);
    ctrl.shutdown();
}

#[path = "capacity_observations.rs"]
mod capacity_observations;
