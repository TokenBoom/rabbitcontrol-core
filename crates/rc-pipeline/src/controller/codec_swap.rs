use super::async_worker::{
    drain_pipelined_in_flight, fail_remaining_in_flight, AsyncSharedState, InFlightCounters,
    InFlightDecodeMeta, PIPELINED_DRAIN_TIMEOUT,
};
use super::{ClockSlot, CodecDecodeFailure, DecodeRetryPermit, DecoderSwapSlot, RetryPermitSlot};
use crate::{CodecRestrictionReason, PipelineConfig};
use rc_decode::Decoder;
use rc_render::Renderer;
use rc_types::{FrameKind, FrameSeq, Resolution, Timestamp};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::Mutex;

/// 常规单帧解码 deadline 余量（微秒；6ms 兼顾 Retina/1080p 硬解瞬态波动与 120fps 节拍）。
const DECODE_BUDGET_US: u32 = 6_000;
/// 高分屏（>2.6M 像素）P 帧解码 deadline 余量（微秒）。
const HIGH_RES_DECODE_BUDGET_US: u32 = 10_000;
/// IDR 关键帧解码 deadline 余量（微秒；覆盖首帧冷启动与高分 IDR 完整重建，避免误跳过首帧上屏）。
const IDR_DECODE_BUDGET_US: u32 = 50_000;

pub(super) const fn pack_resolution(res: Resolution) -> u64 {
    ((res.width as u64) << 32) | (res.height as u64)
}

pub(super) const fn unpack_resolution(packed: u64) -> Resolution {
    Resolution::new((packed >> 32) as u32, packed as u32)
}

pub(super) const fn encode_failed_codec_u8(codec: Option<rc_encode::Codec>) -> u8 {
    match codec {
        None => 0,
        Some(rc_encode::Codec::H264) => 1,
        Some(rc_encode::Codec::Hevc) => 2,
        Some(rc_encode::Codec::Av1) => 3,
    }
}

pub(super) const fn decode_failed_codec_u8(code: u8) -> Option<rc_encode::Codec> {
    match code {
        1 => Some(rc_encode::Codec::H264),
        2 => Some(rc_encode::Codec::Hevc),
        3 => Some(rc_encode::Codec::Av1),
        _ => None,
    }
}

pub(super) fn frame_decode_budget_us_for_resolution(res: Resolution, kind: FrameKind) -> u32 {
    if kind == FrameKind::Idr {
        return IDR_DECODE_BUDGET_US;
    }
    let pixels = u64::from(res.width) * u64::from(res.height);
    if pixels > 2_600_000 {
        HIGH_RES_DECODE_BUDGET_US
    } else {
        DECODE_BUDGET_US
    }
}

pub(super) fn frame_decode_budget_us(cfg: &PipelineConfig, kind: FrameKind) -> u32 {
    frame_decode_budget_us_for_resolution(cfg.resolution, kind)
}

pub(super) fn read_clock(clock: &ClockSlot, fallback_us: u32) -> Timestamp {
    let guard = clock.lock().unwrap_or_else(|e| e.into_inner());
    Timestamp(guard.as_ref().map_or(fallback_us, |c| c()))
}

pub(super) enum SwapStatus {
    /// 目标编解码器与当前解码器一致或已完成热切，可安全送入本帧。
    Ready,
    /// 首次热切至目标编解码器失败：必须拒喂旧解码器并立即向上层上报失败事件。
    FailedNow(CodecDecodeFailure),
    /// 目标编解码器已处于失败熔断等待态：继续拒喂旧解码器（防止 `NeedKeyframe` 风暴）。
    Blocked,
    /// 异步排空旧解码器在途帧期间遇到致命错误（仅异步路径返回）。
    Fatal,
}

pub(super) fn create_swap_decoder(
    cfg: &PipelineConfig,
    target: rc_encode::Codec,
    swap_factory: &DecoderSwapSlot,
) -> Option<rc_types::Result<Box<dyn Decoder>>> {
    let mut next_cfg = cfg.clone();
    next_cfg.codec = target;
    let custom = swap_factory
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(factory) = custom {
        return Some(factory(&next_cfg));
    }
    if cfg.prefer_hardware {
        return Some(crate::select_hardware_decoder_labeled(&next_cfg).map(|(d, _)| d));
    }
    None
}

pub(super) fn take_matching_retry_permit(
    has_permit: &AtomicBool,
    permit_slot: &RetryPermitSlot,
    codec: rc_encode::Codec,
    seq: FrameSeq,
) -> Option<DecodeRetryPermit> {
    if !has_permit.load(Ordering::Acquire) {
        return None;
    }
    let mut guard = permit_slot.lock().unwrap_or_else(|e| e.into_inner());
    let Some(p) = guard.as_ref().copied() else {
        has_permit.store(false, Ordering::Release);
        return None;
    };
    if p.codec == codec && seq.0 >= p.start_seq {
        let permit = guard.take();
        has_permit.store(false, Ordering::Release);
        permit
    } else if p.codec != codec && seq.0 >= p.start_seq {
        // 对端已切至其他编码格式的新尝试区间：清掉陈旧许可，避免后续每帧重复持锁。
        *guard = None;
        has_permit.store(false, Ordering::Release);
        None
    } else {
        None
    }
}

pub(super) fn classify_decoder_swap_error(err: &rc_types::Error) -> CodecRestrictionReason {
    let lower = err.to_string().to_ascii_lowercase();
    if lower.contains("hardware") && (lower.contains("required") || lower.contains("unavailable")) {
        CodecRestrictionReason::HardwareDisabled
    } else if lower.contains("unsupported") || lower.contains("no implementation") {
        CodecRestrictionReason::NoImplementation
    } else {
        CodecRestrictionReason::DecoderInitFailed
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn maybe_swap_decoder_for_codec(
    cfg: &PipelineConfig,
    active_codec: &mut rc_encode::Codec,
    failed_codec: &mut Option<rc_encode::Codec>,
    decoder: &mut Option<Box<dyn Decoder>>,
    swap_factory: &DecoderSwapSlot,
    has_retry_permit: &AtomicBool,
    retry_permit: &RetryPermitSlot,
    target: rc_encode::Codec,
    seq: FrameSeq,
    conn_epoch: u64,
) -> SwapStatus {
    let retry_matched =
        take_matching_retry_permit(has_retry_permit, retry_permit, target, seq).is_some();
    if retry_matched {
        *failed_codec = None;
    }

    // 必须先检查 `decoder.is_none()` 与 `failed_codec`，再放行 `target == *active_codec`，
    // 防止同格式硬解码失败停用后下一帧绕过熔断复活损坏解码器（N05）。
    if !retry_matched {
        if *failed_codec == Some(target) {
            return SwapStatus::Blocked;
        }
        if decoder.is_some() && target == *active_codec {
            *failed_codec = None;
            return SwapStatus::Ready;
        }
    }

    match create_swap_decoder(cfg, target, swap_factory) {
        None => {
            if decoder.is_some() {
                *active_codec = target;
                *failed_codec = None;
                SwapStatus::Ready
            } else {
                *failed_codec = Some(target);
                SwapStatus::FailedNow(CodecDecodeFailure {
                    codec: target,
                    reason: "decoder deactivated and no swap factory available".to_string(),
                    frame_seq: Some(seq),
                    conn_epoch,
                    restriction_reason: CodecRestrictionReason::DecoderInitFailed,
                })
            }
        }
        Some(Ok(new_dec)) => {
            if let Some(mut old_dec) = decoder.take() {
                let _ = old_dec.flush();
            }
            *decoder = Some(new_dec);
            *active_codec = target;
            *failed_codec = None;
            SwapStatus::Ready
        }
        Some(Err(err)) => {
            if target == *active_codec || retry_matched {
                if let Some(mut old_dec) = decoder.take() {
                    let _ = old_dec.flush();
                }
            }
            *failed_codec = Some(target);
            SwapStatus::FailedNow(CodecDecodeFailure {
                codec: target,
                reason: err.to_string(),
                frame_seq: Some(seq),
                conn_epoch,
                restriction_reason: classify_decoder_swap_error(&err),
            })
        }
    }
}

/// 异步模式编解码切换：仅当确实需要切换且新解码器成功创建时才排空旧解码器在途帧；
/// 创建失败时严禁把新码流喂给旧解码器，而是标记 `failed_codec` 并立即产出 [`CodecDecodeFailure`]。
#[allow(clippy::too_many_arguments)]
pub(super) fn maybe_swap_async_decoder_for_codec(
    cfg: &PipelineConfig,
    active_codec: &mut rc_encode::Codec,
    active_codec_code_w: &AtomicU8,
    decoder_deactivated_w: &AtomicBool,
    failed_codec: &mut Option<rc_encode::Codec>,
    failed_codec_code_w: &AtomicU8,
    decoder: &mut Option<Box<dyn Decoder>>,
    renderer: &mut dyn Renderer,
    swap_factory: &DecoderSwapSlot,
    has_retry_permit: &AtomicBool,
    retry_permit: &RetryPermitSlot,
    recoverable_decode_errors: &AtomicBool,
    in_flight: &mut VecDeque<InFlightDecodeMeta>,
    counters: InFlightCounters<'_>,
    held_idr: usize,
    clock_w: &ClockSlot,
    shared_w: &Mutex<AsyncSharedState>,
    need_kf_w: &AtomicBool,
    waiting_kf_w: &AtomicBool,
    disp_w: &AtomicU64,
    target: rc_encode::Codec,
    seq: FrameSeq,
    conn_epoch: u64,
) -> SwapStatus {
    let retry_matched =
        take_matching_retry_permit(has_retry_permit, retry_permit, target, seq).is_some();
    if retry_matched {
        *failed_codec = None;
        failed_codec_code_w.store(0, Ordering::Release);
    }

    if !retry_matched {
        if *failed_codec == Some(target) {
            return SwapStatus::Blocked;
        }
        if decoder.is_some() && target == *active_codec {
            *failed_codec = None;
            failed_codec_code_w.store(0, Ordering::Release);
            return SwapStatus::Ready;
        }
    }

    let new_dec = match create_swap_decoder(cfg, target, swap_factory) {
        None => {
            if decoder.is_some() {
                *active_codec = target;
                active_codec_code_w.store(encode_failed_codec_u8(Some(target)), Ordering::Release);
                decoder_deactivated_w.store(false, Ordering::Release);
                *failed_codec = None;
                failed_codec_code_w.store(0, Ordering::Release);
                return SwapStatus::Ready;
            }
            *failed_codec = Some(target);
            failed_codec_code_w.store(encode_failed_codec_u8(Some(target)), Ordering::Release);
            decoder_deactivated_w.store(true, Ordering::Release);
            need_kf_w.store(false, Ordering::Release);
            return SwapStatus::FailedNow(CodecDecodeFailure {
                codec: target,
                reason: "decoder deactivated and no swap factory available".to_string(),
                frame_seq: Some(seq),
                conn_epoch,
                restriction_reason: CodecRestrictionReason::DecoderInitFailed,
            });
        }
        Some(Ok(d)) => d,
        Some(Err(err)) => {
            if target == *active_codec || retry_matched {
                fail_remaining_in_flight(in_flight, counters, 1, held_idr, shared_w);
                if let Some(mut old_dec) = decoder.take() {
                    let _ = old_dec.flush();
                }
                decoder_deactivated_w.store(true, Ordering::Release);
            }
            *failed_codec = Some(target);
            failed_codec_code_w.store(encode_failed_codec_u8(Some(target)), Ordering::Release);
            need_kf_w.store(false, Ordering::Release);
            return SwapStatus::FailedNow(CodecDecodeFailure {
                codec: target,
                reason: err.to_string(),
                frame_seq: Some(seq),
                conn_epoch,
                restriction_reason: classify_decoder_swap_error(&err),
            });
        }
    };
    if let Some(old_dec) = decoder.as_mut() {
        if !in_flight.is_empty()
            && drain_pipelined_in_flight(
                PIPELINED_DRAIN_TIMEOUT,
                old_dec.as_mut(),
                renderer,
                in_flight,
                counters,
                1,
                held_idr,
                clock_w,
                shared_w,
                need_kf_w,
                waiting_kf_w,
                disp_w,
                recoverable_decode_errors.load(Ordering::Acquire),
                false,
            )
        {
            return SwapStatus::Fatal;
        }
        let _ = old_dec.flush();
    }
    *decoder = Some(new_dec);
    *active_codec = target;
    active_codec_code_w.store(encode_failed_codec_u8(Some(target)), Ordering::Release);
    decoder_deactivated_w.store(false, Ordering::Release);
    *failed_codec = None;
    failed_codec_code_w.store(0, Ordering::Release);
    SwapStatus::Ready
}
