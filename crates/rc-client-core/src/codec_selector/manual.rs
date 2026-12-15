//! 硬件编解码手动选择纯函数裁决器与候选梯队构造器。
//!
//! 严格按以下顺序裁决（严格要求双端均支持硬件编解码，不支持硬编或硬解一律禁止选中）：
//! 1. 协议约束（如 AV1 扩展标志位）；
//! 2. 旧对端能力表约束；
//! 3. 双端硬件实现约束（被控端必须硬编 `VerifiedHardware | DeclaredHardware`，控制端必须硬解 `VerifiedHardware | DeclaredHardware`；软件/未知/不支持均禁止选中）；
//! 4. 双端已确认硬件物理尺寸上限约束。

use rc_encode::Codec;
use rc_pipeline::{
    CodecAccelerationEvidence, CodecCapability, CodecDirection, CodecEvidence,
    CodecEvidenceSnapshot, CodecRestrictionReason, CodecSupportState,
};
use serde::{Deserialize, Serialize};

use super::{CodecCircuitBreaker, ResolutionTier};

/// 单个编码格式在手动/展示视角下的裁决结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManualCodecDecision {
    /// 目标格式。
    pub codec: Codec,
    /// 当前是否允许用户手动发起一次真实尝试。
    pub allowed: bool,
    /// 自动模式是否将该格式视为已确认推荐候选。
    pub recommended: bool,
    /// 被控端（编码侧）支持状态。
    pub encode_support: CodecSupportState,
    /// 控制端（解码侧）支持状态。
    pub decode_support: CodecSupportState,
    /// 被控端（编码侧）加速证据。
    pub encode_acceleration: CodecAccelerationEvidence,
    /// 控制端（解码侧）加速证据。
    pub decode_acceleration: CodecAccelerationEvidence,
    /// 受限或提示原因（禁用原因或风险提醒，有限枚举）。
    pub reason: CodecRestrictionReason,
    /// 即使处于历史失败或未知态，是否允许用户显式触发重试。
    pub can_retry: bool,
}

/// 手动选择裁决输入上下文（纯数据，无 I/O、无锁、可确定性单测）。
#[derive(Debug, Clone, Copy)]
pub struct ManualCodecContext<'a> {
    /// 被控端编码依据列表。
    pub host_encode_evidence: &'a [CodecEvidence],
    /// 控制端解码依据列表。
    pub client_decode_evidence: &'a [CodecEvidence],
    /// 被控端旧版编码能力表（仅用于判断自动模式是否已证实推荐，不作为手动硬门槛）。
    pub host_legacy_encode_caps: &'a [CodecCapability],
    /// 控制端旧版解码能力表（仅用于判断自动模式是否已证实推荐）。
    pub client_legacy_decode_caps: &'a [CodecCapability],
    /// 对端是否已协商 AV1 扩展线格式标志位。
    pub supports_ext_codec_flags: bool,
    /// 对端是否已启用 `codec_choice_v1`（未启用时对旧端能力列表之外的格式给出 `PeerLegacy` 提示）。
    pub peer_v1_active: bool,
    /// 本次目标物理流宽度（像素，0 表示忽略尺寸硬上限检查）。
    pub physical_width: u32,
    /// 本次目标物理流高度（像素，0 表示忽略尺寸硬上限检查）。
    pub physical_height: u32,
    /// 会话级熔断器引用（仅影响 `recommended` 与 `RuntimeFailed` 提示，不阻断手动重试）。
    pub breaker: &'a CodecCircuitBreaker,
}

fn find_evidence(list: &[CodecEvidence], direction: CodecDirection, codec: Codec) -> CodecEvidence {
    list.iter()
        .find(|e| e.codec == codec && e.direction == direction)
        .cloned()
        .unwrap_or(
            // 缺项绝不推导为「肯定不支持」——但若无任何候选声明则标记 Unknown + has_candidate=false。
            CodecEvidence {
                direction,
                codec,
                support: CodecSupportState::Unknown,
                has_candidate: false,
                acceleration: CodecAccelerationEvidence::Unverified,
                max_width: None,
                max_height: None,
                reason: CodecRestrictionReason::UnknownCapability,
                revision: 0,
            },
        )
}

/// 计算指定格式经双端已确认硬件物理尺寸上限交集后的最大 `(max_width, max_height)`。
///
/// 仅采纳 `CodecEvidence` 中平台显式确认的物理上限（`Some`）；未确认的维度返回 `None`，
/// 绝不把推荐像素率、未测尺寸或逻辑点数当硬上限。
pub fn confirmed_manual_max_dimensions(
    host_encode_evidence: &[CodecEvidence],
    client_decode_evidence: &[CodecEvidence],
    codec: Codec,
) -> Option<(u32, u32)> {
    let enc = host_encode_evidence
        .iter()
        .find(|e| e.codec == codec && e.direction == CodecDirection::Encode);
    let dec = client_decode_evidence
        .iter()
        .find(|e| e.codec == codec && e.direction == CodecDirection::Decode);
    let max_w = match (
        enc.and_then(|e| e.max_width.filter(|&v| v > 0)),
        dec.and_then(|d| d.max_width.filter(|&v| v > 0)),
    ) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    };
    let max_h = match (
        enc.and_then(|e| e.max_height.filter(|&v| v > 0)),
        dec.and_then(|d| d.max_height.filter(|&v| v > 0)),
    ) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    };
    match (max_w, max_h) {
        (Some(w), Some(h)) if w > 0 && h > 0 => Some((w, h)),
        _ => None,
    }
}

fn exceeds_confirmed_ceiling(ev: &CodecEvidence, width: u32, height: u32) -> bool {
    if width == 0 || height == 0 {
        return false;
    }
    if let Some(mw) = ev.max_width {
        if mw > 0 && width > mw {
            return true;
        }
    }
    if let Some(mh) = ev.max_height {
        if mh > 0 && height > mh {
            return true;
        }
    }
    false
}

/// 判断单侧编解码证据是否明确具备硬件加速能力（排除软件实现、未确认、探测中与不支持）。
pub const fn is_hardware_evidence(ev: &CodecEvidence) -> bool {
    matches!(ev.support, CodecSupportState::Supported)
        && ev.has_candidate
        && matches!(
            ev.acceleration,
            CodecAccelerationEvidence::VerifiedHardware
                | CodecAccelerationEvidence::DeclaredHardware
        )
}

fn non_hardware_restriction_reason(ev: &CodecEvidence) -> CodecRestrictionReason {
    if ev.reason != CodecRestrictionReason::None
        && ev.reason != CodecRestrictionReason::LowPerformance
    {
        return ev.reason;
    }
    match ev.support {
        CodecSupportState::Probing => CodecRestrictionReason::Probing,
        CodecSupportState::Unsupported => CodecRestrictionReason::NoImplementation,
        CodecSupportState::Supported => {
            if !ev.has_candidate || ev.acceleration == CodecAccelerationEvidence::Software {
                CodecRestrictionReason::NoImplementation
            } else {
                CodecRestrictionReason::UnknownCapability
            }
        }
        CodecSupportState::Unknown => {
            if !ev.has_candidate {
                CodecRestrictionReason::NoImplementation
            } else {
                CodecRestrictionReason::UnknownCapability
            }
        }
    }
}

/// 裁决单个编码格式的手动可用性、推荐状态与有限受限原因。
pub fn evaluate_manual_codec(ctx: &ManualCodecContext<'_>, codec: Codec) -> ManualCodecDecision {
    let enc = find_evidence(ctx.host_encode_evidence, CodecDirection::Encode, codec);
    let dec = find_evidence(ctx.client_decode_evidence, CodecDirection::Decode, codec);
    let tier = if ctx.physical_width > 0 && ctx.physical_height > 0 {
        ResolutionTier::from_dimensions(ctx.physical_width, ctx.physical_height)
    } else {
        ResolutionTier::Fhd1080
    };
    let breaker_tripped = ctx.breaker.is_tripped(codec, tier);

    let base = ManualCodecDecision {
        codec,
        allowed: false,
        recommended: false,
        encode_support: enc.support,
        decode_support: dec.support,
        encode_acceleration: enc.acceleration,
        decode_acceleration: dec.acceleration,
        reason: CodecRestrictionReason::None,
        can_retry: false,
    };

    // 1. 协议约束（AV1 必须双端协商扩展标志位）
    if codec == Codec::Av1 && !ctx.supports_ext_codec_flags {
        return ManualCodecDecision {
            reason: CodecRestrictionReason::ProtocolUnsupported,
            ..base
        };
    }

    // 2. 对端为旧版本客户端时，仅允许双端旧能力列表已声明或 H.264 兜底，不越界试探
    if !ctx.peer_v1_active && codec != Codec::H264 {
        let host_legacy_present = ctx.host_legacy_encode_caps.iter().any(|c| c.codec == codec);
        let client_legacy_present = ctx
            .client_legacy_decode_caps
            .iter()
            .any(|c| c.codec == codec);
        if !host_legacy_present || !client_legacy_present {
            return ManualCodecDecision {
                reason: CodecRestrictionReason::PeerLegacy,
                ..base
            };
        }
    }

    // 3. 严格双端硬件编解码检查：被控端必须支持硬编，控制端必须支持硬解；软件/未知/探测中/不支持一律禁止选中。
    let enc_hw = is_hardware_evidence(&enc);
    let dec_hw = is_hardware_evidence(&dec);
    if !enc_hw || !dec_hw {
        let reason = match (enc_hw, dec_hw) {
            (false, true) => non_hardware_restriction_reason(&enc),
            (true, false) => non_hardware_restriction_reason(&dec),
            (false, false) => {
                let enc_reason = non_hardware_restriction_reason(&enc);
                let dec_reason = non_hardware_restriction_reason(&dec);
                if enc_reason == CodecRestrictionReason::Probing
                    || dec_reason == CodecRestrictionReason::Probing
                {
                    CodecRestrictionReason::Probing
                } else if enc_reason == CodecRestrictionReason::NoImplementation
                    || dec_reason == CodecRestrictionReason::NoImplementation
                {
                    CodecRestrictionReason::NoImplementation
                } else {
                    enc_reason
                }
            }
            (true, true) => unreachable!(),
        };
        return ManualCodecDecision { reason, ..base };
    }

    // 4. 已确认硬件物理尺寸上限检查（严禁把像素率或未测尺寸当硬上限）
    if exceeds_confirmed_ceiling(&enc, ctx.physical_width, ctx.physical_height)
        || exceeds_confirmed_ceiling(&dec, ctx.physical_width, ctx.physical_height)
    {
        return ManualCodecDecision {
            reason: CodecRestrictionReason::ResolutionExceeded,
            ..base
        };
    }

    // 5. 双端硬编+硬解且尺寸合法：允许选中（历史熔断仅作提示，不阻断手动重试；不再输出 LowPerformance）。
    let advisory = if breaker_tripped {
        CodecRestrictionReason::RuntimeFailed
    } else {
        CodecRestrictionReason::None
    };

    ManualCodecDecision {
        allowed: true,
        recommended: !breaker_tripped,
        reason: advisory,
        can_retry: true,
        ..base
    }
}

/// 固定优先级顺序（AV1 > HEVC > H.264）产出三项手动裁决结果，保证全平台基准序一致。
pub fn evaluate_all_manual_codecs(ctx: &ManualCodecContext<'_>) -> [ManualCodecDecision; 3] {
    [
        evaluate_manual_codec(ctx, Codec::Av1),
        evaluate_manual_codec(ctx, Codec::Hevc),
        evaluate_manual_codec(ctx, Codec::H264),
    ]
}

/// 构造本次手动切换的有序、去重、合法硬件候选梯队：`[目标, 上一套可用配置(若仍合法), AV1, HEVC, H.264]`。
///
/// 严格约束：
/// - 仅包含通过 [`evaluate_manual_codec`] 双端硬件校验的格式，绝不包含已知不支持硬编或硬解的格式；
/// - 其余候选按 `AV1 > HEVC > H.264` 顺序排列；
/// - 调用方可传入 `excluded` 列表（例如本次操作内已失败的格式）以防回环重试。
pub fn build_manual_candidate_ladder(
    ctx: &ManualCodecContext<'_>,
    requested: Codec,
    previous_working: Option<Codec>,
    excluded: &[Codec],
) -> Vec<Codec> {
    let mut out = Vec::with_capacity(3);
    let mut try_push = |codec: Codec| {
        if excluded.contains(&codec) || out.contains(&codec) {
            return;
        }
        if evaluate_manual_codec(ctx, codec).allowed {
            out.push(codec);
        }
    };
    try_push(requested);
    if let Some(prev) = previous_working {
        try_push(prev);
    }
    for fallback in [Codec::Av1, Codec::Hevc, Codec::H264] {
        try_push(fallback);
    }
    out
}

/// 为缺少独立证据的调用方构造只含某方向的临时快照辅助函数。
pub fn fallback_evidence_for_direction(
    direction: CodecDirection,
    legacy_caps: &[CodecCapability],
    revision: u64,
) -> Vec<CodecEvidence> {
    let snap = match direction {
        CodecDirection::Encode => {
            CodecEvidenceSnapshot::from_legacy_caps(legacy_caps, &[], revision)
        }
        CodecDirection::Decode => {
            CodecEvidenceSnapshot::from_legacy_caps(&[], legacy_caps, revision)
        }
    };
    match direction {
        CodecDirection::Encode => snap.encode,
        CodecDirection::Decode => snap.decode,
    }
}

#[cfg(test)]
#[path = "manual_tests.rs"]
mod manual_tests;
