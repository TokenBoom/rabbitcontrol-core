//! 旧版对端（无 `codec_choice_v1` 扩展或本地关闭 v1 撤回开关）时的被控端能力与证据合成辅助。

use rc_encode::Codec;
use rc_pipeline::{
    CodecAccelerationEvidence, CodecCapability, CodecDirection, CodecEvidence,
    CodecRestrictionReason, CodecSupportState,
};

use crate::display_ctrl::StreamCodec;

use super::codec_choice_client::CANONICAL_CODEC_ORDER;

pub(super) fn synthesize_legacy_host_encode_caps(
    host_supports_hevc: bool,
    host_supports_ext_codec_flags: bool,
    host_legacy_supported: &[String],
) -> Vec<CodecCapability> {
    let mut caps = Vec::new();
    let has_in_list = |target: StreamCodec| {
        host_legacy_supported
            .iter()
            .any(|s| StreamCodec::parse_lossy(s) == Some(target))
    };
    caps.push(CodecCapability {
        codec: Codec::H264,
        hardware: true,
        max_width: 4096,
        max_height: 2160,
        max_pixel_rate: 4096 * 2160 * 60,
        screen_content_tools: false,
        chroma: rc_pipeline::ChromaSubsampling::Yuv420,
        latency_tier: rc_pipeline::LatencyTier::Low,
    });
    if host_supports_hevc || has_in_list(StreamCodec::Hevc) {
        caps.push(CodecCapability {
            codec: Codec::Hevc,
            hardware: true,
            max_width: 4096,
            max_height: 2160,
            max_pixel_rate: 4096 * 2160 * 60,
            screen_content_tools: false,
            chroma: rc_pipeline::ChromaSubsampling::Yuv420,
            latency_tier: rc_pipeline::LatencyTier::Low,
        });
    }
    if host_supports_ext_codec_flags && has_in_list(StreamCodec::Av1) {
        caps.push(CodecCapability {
            codec: Codec::Av1,
            hardware: true,
            max_width: 4096,
            max_height: 2160,
            max_pixel_rate: 4096 * 2160 * 60,
            screen_content_tools: false,
            chroma: rc_pipeline::ChromaSubsampling::Yuv420,
            latency_tier: rc_pipeline::LatencyTier::Low,
        });
    }
    caps
}

pub(super) fn synthesize_fallback_host_encode_evidence(
    peer_legacy_confirmed: bool,
    host_supports_hevc: bool,
    host_supports_ext_codec_flags: bool,
    host_legacy_supported: &[String],
) -> Vec<CodecEvidence> {
    let has_in_list = |target: StreamCodec| {
        host_legacy_supported
            .iter()
            .any(|s| StreamCodec::parse_lossy(s) == Some(target))
    };
    CANONICAL_CODEC_ORDER
        .into_iter()
        .map(|codec| {
            if !peer_legacy_confirmed {
                return CodecEvidence {
                    direction: CodecDirection::Encode,
                    codec,
                    support: CodecSupportState::Probing,
                    has_candidate: true,
                    acceleration: CodecAccelerationEvidence::Unverified,
                    max_width: None,
                    max_height: None,
                    reason: CodecRestrictionReason::Probing,
                    revision: 0,
                };
            }
            let supported = match codec {
                Codec::H264 => true,
                Codec::Hevc => host_supports_hevc || has_in_list(StreamCodec::Hevc),
                Codec::Av1 => host_supports_ext_codec_flags && has_in_list(StreamCodec::Av1),
            };
            if supported {
                CodecEvidence {
                    direction: CodecDirection::Encode,
                    codec,
                    support: CodecSupportState::Supported,
                    has_candidate: true,
                    acceleration: CodecAccelerationEvidence::DeclaredHardware,
                    max_width: None,
                    max_height: None,
                    reason: CodecRestrictionReason::None,
                    revision: 0,
                }
            } else {
                CodecEvidence {
                    direction: CodecDirection::Encode,
                    codec,
                    support: CodecSupportState::Unsupported,
                    has_candidate: false,
                    acceleration: CodecAccelerationEvidence::Unverified,
                    max_width: None,
                    max_height: None,
                    reason: if codec == Codec::Av1 && !host_supports_ext_codec_flags {
                        CodecRestrictionReason::ProtocolUnsupported
                    } else {
                        CodecRestrictionReason::PeerLegacy
                    },
                    revision: 0,
                }
            }
        })
        .collect()
}
