//! 编解码能力事实（`CodecEvidence`）与按次尝试策略（`CodecAttemptPolicy`）。
//!
//! 本模块将「是否存在可调用的硬件/软件候选」与「自动推荐性能评分」彻底解耦：
//! - 平台实现通过 [`crate::PlatformMediaProvider::codec_evidence_snapshot`] 声明每个方向、
//!   每种格式的真实支持状态与加速证据；
//! - `rc-client-core::codec_selector::manual` 基于本模块的跨平台结构做统一裁决；
//! - 平台工厂通过 [`crate::PlatformMediaProvider::create_encoder_for_attempt`] 与
//!   [`crate::PlatformMediaProvider::create_decoder_for_attempt`] 接收按会话隔离的尝试策略，
//!   避免经由环境变量或全局单例串会话。

use rc_decode::Decoder;
use rc_encode::{Codec, Encoder};
use serde::{Deserialize, Serialize};

use crate::CodecCapability;

/// 编解码能力所属方向（被控端仅看 `Encode`，控制端仅看 `Decode`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodecDirection {
    /// 编码方向（被控端 / Host）。
    Encode,
    /// 解码方向（控制端 / Controller）。
    Decode,
}

/// 某方向、某格式的真实支持状态（与性能评分完全解耦）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodecSupportState {
    /// 已确认存在可用实现。
    Supported,
    /// 后台探测进行中。
    Probing,
    /// 已明确确认不存在可用实现或被硬性约束禁用。
    Unsupported,
    /// 尚未可靠确认（例如探测异常、超时、无厂商证据，或未来版本新增状态），若存在候选仍允许手动尝试。
    #[serde(other)]
    Unknown,
}

/// 编解码后端的硬件加速证据等级（禁止把未证实或软件后端伪报为已验证硬件）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodecAccelerationEvidence {
    /// 经实测或运行时硬件接口核验（如 DXGI 显存纹理输出、VT 硬件会话属性、原厂硬编/硬解）。
    VerifiedHardware,
    /// 平台/系统 API 声明支持硬件，但尚未在本会话完成运行时硬件证据核验。
    DeclaredHardware,
    /// 明确运行在 CPU 软件编解码路径。
    Software,
    /// 尚未获取可信加速证据或未来未知枚举值（界面应显示「硬件加速未确认」，不得直接标「硬解/硬编」）。
    #[default]
    #[serde(other)]
    Unverified,
}

impl CodecAccelerationEvidence {
    /// 当前证据是否可归类为硬件加速（含实测核验与平台声明）。
    pub const fn is_hardware(self) -> bool {
        matches!(self, Self::VerifiedHardware | Self::DeclaredHardware)
    }
}

/// 有限受限/提示原因枚举（跨端线协议禁止夹带原始驱动报错、本地路径或设备 UID）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodecRestrictionReason {
    /// 无受限原因。
    #[default]
    None,
    /// 当前角色未编译或设备不存在对应编解码实现。
    NoImplementation,
    /// 用户显式关闭了硬件编解码或平台策略禁用硬件。
    HardwareDisabled,
    /// 对端未协商所需扩展协议位（例如 AV1 扩展标志位）。
    ProtocolUnsupported,
    /// 当前物理流分辨率超过已确认的硬件最大宽高上限。
    ResolutionExceeded,
    /// 后台能力探测仍在进行中。
    Probing,
    /// 能力状态尚未可靠确认（可手动尝试）。
    UnknownCapability,
    /// 性能探测评分偏低（影响自动推荐，不阻止手动尝试已有候选）。
    LowPerformance,
    /// 本会话历史上曾出现运行失败/熔断（自动避开，手动允许重试一次）。
    RuntimeFailed,
    /// 编码器初始化失败。
    EncoderInitFailed,
    /// 解码器初始化失败。
    DecoderInitFailed,
    /// 运行中解码失败。
    DecodeFailed,
    /// 运行中编码失败。
    EncodeFailed,
    /// 设备硬件会话繁忙或重检忙，可稍后重试。
    Busy,
    /// 请求无效、过期或连接上下文不匹配。
    InvalidRequest,
    /// 对端为旧版本客户端，仅支持既有能力范围。
    PeerLegacy,
    /// 前向兼容兜底：收到未来版本新增的未知枚举值时归入本项。
    #[serde(other)]
    Unknown,
}

/// 单方向、单格式的编解码能力依据。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CodecEvidence {
    /// 能力方向（`encode` / `decode`）。
    pub direction: CodecDirection,
    /// 编解码格式（`h264` / `hevc` / `av1`）。
    pub codec: Codec,
    /// 真实支持状态。
    pub support: CodecSupportState,
    /// 当前会话工厂是否具备可调用的候选后端。
    pub has_candidate: bool,
    /// 硬件加速证据等级。
    #[serde(default)]
    pub acceleration: CodecAccelerationEvidence,
    /// 已确认的硬件物理最大宽度（像素）；未确认时为 `None`，严禁把推荐像素率或未测尺寸填入。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_width: Option<u32>,
    /// 已确认的硬件物理最大高度（像素）；未确认时为 `None`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_height: Option<u32>,
    /// 受限或提示原因。
    #[serde(default)]
    pub reason: CodecRestrictionReason,
    /// 采样修订号（单调递增）。
    #[serde(default)]
    pub revision: u64,
}

impl CodecEvidence {
    /// 构造一条「明确无实现」的依据。
    pub const fn unsupported(
        direction: CodecDirection,
        codec: Codec,
        reason: CodecRestrictionReason,
        revision: u64,
    ) -> Self {
        Self {
            direction,
            codec,
            support: CodecSupportState::Unsupported,
            has_candidate: false,
            acceleration: CodecAccelerationEvidence::Unverified,
            max_width: None,
            max_height: None,
            reason,
            revision,
        }
    }

    /// 构造一条「已确认具备候选」的依据。
    pub const fn supported(
        direction: CodecDirection,
        codec: Codec,
        acceleration: CodecAccelerationEvidence,
        revision: u64,
    ) -> Self {
        Self {
            direction,
            codec,
            support: CodecSupportState::Supported,
            has_candidate: true,
            acceleration,
            max_width: None,
            max_height: None,
            reason: CodecRestrictionReason::None,
            revision,
        }
    }

    /// 附加已确认的物理最大宽高上限（`0` 视为未确认）。
    pub const fn with_confirmed_max_dims(mut self, max_width: u32, max_height: u32) -> Self {
        if max_width > 0 && max_height > 0 {
            self.max_width = Some(max_width);
            self.max_height = Some(max_height);
        }
        self
    }

    /// 附加受限或提示原因。
    pub const fn with_reason(mut self, reason: CodecRestrictionReason) -> Self {
        self.reason = reason;
        self
    }
}

/// 平台双方向（编码 + 解码）的编解码能力依据快照。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CodecEvidenceSnapshot {
    /// 编码方向依据（覆盖 `AV1` / `HEVC` / `H264`）。
    #[serde(default)]
    pub encode: Vec<CodecEvidence>,
    /// 解码方向依据（覆盖 `AV1` / `HEVC` / `H264`）。
    #[serde(default)]
    pub decode: Vec<CodecEvidence>,
    /// 本快照对应的采样修订号。
    #[serde(default)]
    pub revision: u64,
}

impl CodecEvidenceSnapshot {
    /// 固定枚举顺序：AV1、HEVC、H.264。
    pub const ALL_CODECS: [Codec; 3] = [Codec::Av1, Codec::Hevc, Codec::H264];

    /// 由既有 [`CodecCapability`] 列表推导保守的能力依据（用于尚未覆写新 trait 方法的平台）。
    ///
    /// 注意：为防止既有保守硬编码高度（如 macOS `2880`/`2304` 或 Android `1080` 下限）被误当硬上限，
    /// 默认推导将 `max_width`/`max_height` 保持 `None`，仅由显式实现新接口的平台填入已确认物理上限。
    pub fn from_legacy_caps(
        encode_caps: &[CodecCapability],
        decode_caps: &[CodecCapability],
        revision: u64,
    ) -> Self {
        Self {
            encode: derive_direction_evidence(CodecDirection::Encode, encode_caps, revision),
            decode: derive_direction_evidence(CodecDirection::Decode, decode_caps, revision),
            revision,
        }
    }

    /// 查询编码方向指定格式的依据。
    pub fn encode_for(&self, codec: Codec) -> Option<&CodecEvidence> {
        self.encode.iter().find(|e| e.codec == codec)
    }

    /// 查询解码方向指定格式的依据。
    pub fn decode_for(&self, codec: Codec) -> Option<&CodecEvidence> {
        self.decode.iter().find(|e| e.codec == codec)
    }
}

fn derive_direction_evidence(
    direction: CodecDirection,
    caps: &[CodecCapability],
    revision: u64,
) -> Vec<CodecEvidence> {
    CodecEvidenceSnapshot::ALL_CODECS
        .into_iter()
        .map(|codec| {
            let best_hw = caps.iter().find(|c| c.codec == codec && c.hardware);
            let best_sw = caps.iter().find(|c| c.codec == codec && !c.hardware);
            if best_hw.is_some() {
                CodecEvidence::supported(
                    direction,
                    codec,
                    CodecAccelerationEvidence::DeclaredHardware,
                    revision,
                )
            } else if best_sw.is_some() {
                CodecEvidence::supported(
                    direction,
                    codec,
                    CodecAccelerationEvidence::Software,
                    revision,
                )
            } else {
                CodecEvidence::unsupported(
                    direction,
                    codec,
                    CodecRestrictionReason::NoImplementation,
                    revision,
                )
            }
        })
        .collect()
}

/// 单次编解码器创建尝试的模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodecAttemptMode {
    /// 自动模式：沿用平台既有的性能评分与自动路由策略。
    #[default]
    Auto,
    /// 手动模式：尊重用户显式选择的格式，允许尝试性能评分偏低但合法的硬件候选。
    Manual,
}

/// 按次传递的会话级编解码器创建策略（严禁通过环境变量或全局单例跨会话共享）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CodecAttemptPolicy {
    /// 自动或手动尝试模式。
    pub mode: CodecAttemptMode,
    /// 是否强制要求硬件路径（为 `true` 时，禁止静默落入软件或 Fake 后端）。
    pub require_hardware: bool,
    /// 是否允许尝试性能评分偏低或探测未确认的合法硬件候选（仍遵守正确性拒绝规则）。
    pub allow_low_perf_candidate: bool,
    /// 是否跳过仅进程内缓存的负面软探针（如 macOS 历史 HEVC 探测失败标记），直接尝试真实工厂。
    pub bypass_soft_probe_cache: bool,
    /// 本次操作的单调尝试编号（诊断/去重用）。
    pub attempt_id: u64,
}

impl CodecAttemptPolicy {
    /// 自动模式默认策略（与既有行为完全等价）。
    pub const fn auto(require_hardware: bool) -> Self {
        Self {
            mode: CodecAttemptMode::Auto,
            require_hardware,
            allow_low_perf_candidate: false,
            bypass_soft_probe_cache: false,
            attempt_id: 0,
        }
    }

    /// 手动模式尝试策略。
    pub const fn manual(require_hardware: bool, attempt_id: u64) -> Self {
        Self {
            mode: CodecAttemptMode::Manual,
            require_hardware,
            allow_low_perf_candidate: true,
            bypass_soft_probe_cache: true,
            attempt_id,
        }
    }
}

/// 平台工厂构造出的编码器及其结构化加速证据。
pub struct CreatedEncoder {
    /// 编码器实例。
    pub encoder: Box<dyn Encoder>,
    /// 诊断后端标签（如 `"nvenc"` / `"onevpl"` / `"amf"` / `"videotoolbox"` / `"mediafoundation"`）。
    pub label: &'static str,
    /// 本实例的实际硬件加速证据。
    pub acceleration: CodecAccelerationEvidence,
}

/// 平台工厂构造出的解码器及其结构化加速证据。
pub struct CreatedDecoder {
    /// 解码器实例。
    pub decoder: Box<dyn Decoder>,
    /// 诊断后端标签（如 `"nvdec"` / `"onevpl"` / `"amf"` / `"videotoolbox"` / `"mediafoundation"`）。
    pub label: &'static str,
    /// 本实例的实际硬件加速证据。
    pub acceleration: CodecAccelerationEvidence,
}

/// 基于后端标签与可选显式提示做保守的加速证据分类。
///
/// 关键约束：
/// - 绝不把 `"fake"` / `"software"` / `"-sw"` / `"openh264"` 分类为硬件；
/// - 绝不因渲染器字符串（如 `"d3d11"` / `"metal"`）或通用容器名（如裸 `"mediafoundation"` / `"videotoolbox"`）
///   在缺乏显式核验时直接标为 [`CodecAccelerationEvidence::VerifiedHardware`]。
pub fn classify_backend_acceleration(
    label: &str,
    verified_hardware_hint: Option<bool>,
) -> CodecAccelerationEvidence {
    let lower = label.trim().to_ascii_lowercase();
    if lower.is_empty()
        || lower == "sw"
        || lower.contains("fake")
        || lower.contains("openh264")
        || lower.contains("software")
        || lower.contains("c2.android.")
        || lower.contains("omx.google.")
        || lower.contains("x264")
        || lower.contains("x265")
        || lower.contains("dav1d")
        || lower.contains("rav1e")
        || lower.contains("svt-av1")
        || lower.ends_with("-sw")
        || lower.ends_with("_sw")
        || lower.starts_with("sw-")
        || lower.starts_with("sw_")
        || lower.contains("-sw-")
        || lower.contains("_sw_")
        || lower.contains("cpu")
    {
        return CodecAccelerationEvidence::Software;
    }
    if let Some(hw) = verified_hardware_hint {
        return if hw {
            CodecAccelerationEvidence::VerifiedHardware
        } else {
            CodecAccelerationEvidence::Software
        };
    }
    let has_token = |tok: &str| {
        lower == tok
            || lower
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|part| part == tok)
    };
    if has_token("nvenc")
        || has_token("nvdec")
        || has_token("onevpl")
        || has_token("vpl")
        || has_token("amf")
        || has_token("vaapi")
        || lower.ends_with("-hw")
        || lower.contains("hw-verified")
    {
        CodecAccelerationEvidence::VerifiedHardware
    } else {
        // videotoolbox / mediafoundation / mediacodec / d3d11 / metal 等在未显式查询底层硬件属性前
        // 可能存在静默软件兜底或仅为渲染器名，统一保守标为 Unverified。
        CodecAccelerationEvidence::Unverified
    }
}

/// 校验平台工厂返回标签是否违背 `require_hardware` 约束（禁止 Fake/软件冒充硬件成功）。
pub(crate) fn ensure_hardware_policy_satisfied(
    label: &'static str,
    acceleration: CodecAccelerationEvidence,
    policy: &CodecAttemptPolicy,
    is_decode: bool,
) -> rc_types::Result<()> {
    if !policy.require_hardware {
        return Ok(());
    }
    if acceleration == CodecAccelerationEvidence::Software
        || classify_backend_acceleration(label, None) == CodecAccelerationEvidence::Software
    {
        let msg = format!(
            "hardware {} required by attempt policy, but backend '{label}' is software/fake",
            if is_decode { "decoder" } else { "encoder" }
        );
        return Err(if is_decode {
            rc_types::Error::Decoder(msg)
        } else {
            rc_types::Error::Encoder(msg)
        });
    }
    Ok(())
}

/// 查询已注册平台提供的真实 GPU 与驱动版本指纹（用于硬件能力缓存失效判定）；未覆写时返回 `None`。
pub fn platform_hardware_cache_fingerprint() -> Option<(String, String)> {
    crate::platform_provider().and_then(|p| p.hardware_cache_fingerprint())
}

/// 查询已注册平台的双方向编解码能力依据快照；未注册提供者时返回软件 H.264 依据。
pub fn platform_codec_evidence_snapshot() -> CodecEvidenceSnapshot {
    if let Some(provider) = crate::platform_provider() {
        provider.codec_evidence_snapshot()
    } else {
        let sw = crate::default_software_codec_capabilities();
        CodecEvidenceSnapshot::from_legacy_caps(&sw, &sw, 0)
    }
}

/// 复用已探测好的编解码能力清单生成能力依据快照（避免对未覆写新接口的旧平台二次触发 GPU 探测）。
pub fn platform_codec_evidence_snapshot_with_caps(
    encode_caps: &[CodecCapability],
    decode_caps: &[CodecCapability],
) -> CodecEvidenceSnapshot {
    if let Some(provider) = crate::platform_provider() {
        provider.codec_evidence_snapshot_with_caps(encode_caps, decode_caps)
    } else {
        CodecEvidenceSnapshot::from_legacy_caps(encode_caps, decode_caps, 0)
    }
}

/// 按次尝试策略向已注册平台构造编码器（绝不落入 Fake；若 `require_hardware` 则拒绝软件回退）。
pub fn select_encoder_for_attempt(
    cfg: &crate::PipelineConfig,
    policy: &CodecAttemptPolicy,
) -> rc_types::Result<CreatedEncoder> {
    let provider = crate::platform_provider().ok_or_else(|| {
        rc_types::Error::InvalidConfig(format!(
            "no hardware encoder provider registered for codec {}",
            cfg.codec.as_str()
        ))
    })?;
    let created = provider.create_encoder_for_attempt(cfg, policy)?;
    ensure_hardware_policy_satisfied(created.label, created.acceleration, policy, false)?;
    Ok(created)
}

/// 按次尝试策略向已注册平台构造单应用窗口编码器（绝不落入 Fake；若 `require_hardware` 则拒绝软件回退）。
pub fn select_window_encoder_for_attempt(
    cfg: &crate::PipelineConfig,
    policy: &CodecAttemptPolicy,
) -> rc_types::Result<CreatedEncoder> {
    let provider = crate::platform_provider().ok_or_else(|| {
        rc_types::Error::InvalidConfig(format!(
            "no hardware window encoder provider registered for codec {}",
            cfg.codec.as_str()
        ))
    })?;
    let created = provider.create_window_encoder_for_attempt(cfg, policy)?;
    ensure_hardware_policy_satisfied(created.label, created.acceleration, policy, false)?;
    Ok(created)
}

/// 按次尝试策略向已注册平台构造解码器（绝不落入 Fake；若 `require_hardware` 则拒绝软件回退）。
pub fn select_decoder_for_attempt(
    cfg: &crate::PipelineConfig,
    policy: &CodecAttemptPolicy,
) -> rc_types::Result<CreatedDecoder> {
    let provider = crate::platform_provider().ok_or_else(|| {
        rc_types::Error::Decoder(format!(
            "no hardware decoder provider registered for codec {}",
            cfg.codec.as_str()
        ))
    })?;
    let created = provider.create_decoder_for_attempt(cfg, policy)?;
    ensure_hardware_policy_satisfied(created.label, created.acceleration, policy, true)?;
    Ok(created)
}

/// 在用户显式触发强制重检前通知平台层清理进程内可替换探针快照（无锁或短锁，绝不阻塞热路径）。
pub fn prepare_platform_forced_reprobe() {
    if let Some(provider) = crate::platform_provider() {
        provider.prepare_forced_reprobe();
    }
}
