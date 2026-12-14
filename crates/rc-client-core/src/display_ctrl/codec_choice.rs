//! `codec_choice_v1` 端到端显示控制扩展协议（仅经 Stream A 传递，与旧版客户端 100% 向后兼容）。
//!
//! # 设计不变量
//! - 扩展字段采用三态包装 [`CodecChoiceExtField`]（`Absent` / `Valid` / `Invalid`），
//!   通过 `serde_json::Value` 独立反序列化并派生 `Eq`，兼容 `DisplayControlMsg` 的
//!   `#[serde(tag = "kind")]` 内部标签，同时确保坏扩展既不会令基础消息解码失败，
//!   也不会在 v1 已激活后被误当 `Absent` 退回旧逻辑；
//! - 所有列表长度、字符串长度与版本号均在解码边界强制校验（防超大包与脏数据）；
//! - 不在线上传输原始驱动报错字符串、设备 UID 或本地文件路径。

use rc_encode::Codec;
use rc_pipeline::{CodecAccelerationEvidence, CodecEvidence, CodecRestrictionReason};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// 当前端到端编解码选择扩展协议版本号。
pub const CODEC_CHOICE_PROTOCOL_VERSION: u8 = 1;

/// 单方向依据数组上限（仅 AV1 / HEVC / H.264 三项）。
pub const MAX_CODEC_EVIDENCE_ITEMS: usize = 3;

/// `active_backend` 诊断标签允许的最大字节长度（仅短规范标签，禁止夹带原始报错或路径）。
pub const MAX_BACKEND_LABEL_BYTES: usize = 32;

/// 端到端编解码选择模式（自动推荐 vs 用户手动锁定）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodecChoiceMode {
    /// 自动模式：按双方能力、性能评分、画质策略与网络提示动态选型。
    #[default]
    Auto,
    /// 手动模式：优先尊重用户显式指定的格式，仅在硬性约束或运行时耗尽候选时回退。
    Manual,
}

/// Host 对最近一次编解码选择请求的权威结果状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodecOpOutcome {
    /// 目标格式已在 Host 成功应用（注意：控制端仍需等待对应桌面 IDR 确认本机出画）。
    Applied,
    /// 目标格式初始化或运行失败，已自动恢复到其他可用格式。
    Fallback,
    /// 请求因协议、版本、硬上限或无效上下文被无副作用拒绝（原流保持不变）。
    Rejected,
    /// 目标与所有合法回退候选均失败，当前无可用视频流。
    Unavailable,
}

/// Host 回报的最近一次操作结果摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodecOpResult {
    /// 对应的控制端单调请求号（无关联请求的主动运行期回退可为 `0`）。
    pub request_id: u64,
    /// 请求模式。
    pub requested_mode: CodecChoiceMode,
    /// 当 `requested_mode == Manual` 时的请求目标格式。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_codec: Option<Codec>,
    /// 本操作完成后 Host 当前实际工作的编码格式。
    pub actual_codec: Codec,
    /// 本操作的结果状态。
    pub outcome: CodecOpOutcome,
    /// 有限受限/回退/拒绝原因枚举。
    #[serde(default)]
    pub reason: CodecRestrictionReason,
}

/// `Capabilities.codec_choice_v1` 载荷（Host → Controller）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCodecChoiceExt {
    /// 扩展协议版本（必须为 [`CODEC_CHOICE_PROTOCOL_VERSION`]）。
    pub version: u8,
    /// 当前控制连接/接管周期生成的非零随机作用域标识。
    pub scope: u64,
    /// Host 是否已收到并持久化控制端的 `ClientCodecChoiceExt` 解码依据。
    #[serde(default)]
    pub ready: bool,
    /// Host 已确认的最高控制端解码依据修订号。
    #[serde(default)]
    pub acked_decode_rev: u64,
    /// Host 权威状态单调修订号（每次模式/格式/结果/运行回退变更均递增）。
    #[serde(default)]
    pub state_rev: u64,
    /// 当前生效的模式（自动或手动）。
    #[serde(default)]
    pub active_mode: CodecChoiceMode,
    /// 当前 Host 实际生效的视频编码格式。
    pub active_codec: Codec,
    /// 当前 Host 实际编码器的结构化硬件加速证据。
    #[serde(default)]
    pub active_acceleration: CodecAccelerationEvidence,
    /// 当前 Host 实际编码器规范短标签（如 `"nvenc"` / `"onevpl"` / `"videotoolbox"`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_backend: Option<String>,
    /// 本次桌面流尝试对应的起始帧序号下界（`0` 为合法有效序号，不可用 `0` 表示缺失）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_seq: Option<u64>,
    /// 当前正在出画的桌面流所归属的请求号（与被拒绝的最新请求分离，防旧流故障冒充新请求回执）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_stream_req_id: Option<u64>,
    /// 被控端三格式编码依据列表（最多 3 条）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub encode_evidence: Vec<CodecEvidence>,
    /// 最近一次编解码切换/回退/拒绝操作的结果。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_op: Option<CodecOpResult>,
}

/// `ClientMediaCaps.codec_choice_v1` 载荷（Controller → Host）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientCodecChoiceExt {
    /// 扩展协议版本（必须为 [`CODEC_CHOICE_PROTOCOL_VERSION`]）。
    pub version: u8,
    /// 原样回显自 Host 提议的非零连接作用域标识。
    pub scope: u64,
    /// 控制端单调递增的解码依据修订号（`>= 1`）。
    pub decode_caps_rev: u64,
    /// 为 `true` 表示严格 FIFO 切换边界：此后同连接 Stream A 仅发送新版命令。
    #[serde(default)]
    pub activate: bool,
    /// 控制端三格式解码依据列表（最多 3 条）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decode_evidence: Vec<CodecEvidence>,
}

/// 扩展字段校验 trait：在反序列化边界拦截非法版本、零 scope 与超限字段。
pub trait ValidateCodecChoiceExt: Sized {
    /// 返回载荷是否合法。
    fn is_valid_ext(&self) -> bool;
}

impl ValidateCodecChoiceExt for HostCodecChoiceExt {
    fn is_valid_ext(&self) -> bool {
        if self.version != CODEC_CHOICE_PROTOCOL_VERSION || self.scope == 0 {
            return false;
        }
        if self.encode_evidence.len() > MAX_CODEC_EVIDENCE_ITEMS {
            return false;
        }
        if let Some(ref b) = self.active_backend {
            if b.len() > MAX_BACKEND_LABEL_BYTES {
                return false;
            }
        }
        true
    }
}

impl ValidateCodecChoiceExt for ClientCodecChoiceExt {
    fn is_valid_ext(&self) -> bool {
        if self.version != CODEC_CHOICE_PROTOCOL_VERSION
            || self.scope == 0
            || self.decode_caps_rev == 0
        {
            return false;
        }
        if self.decode_evidence.len() > MAX_CODEC_EVIDENCE_ITEMS {
            return false;
        }
        true
    }
}

/// 兼容 `#[serde(tag = "kind")]` + `Eq` 的三态可选扩展包装器。
///
/// - `Absent`：线上传输中未携带该字段或为 `null`；
/// - `Valid(T)`：通过 JSON 结构解析与边界校验；
/// - `Invalid`：对端发送了未知版本、畸形结构或超限载荷；不会令基础消息反序列化失败，
///   同时与 `Absent` 严格区分，避免 v1 已激活后误回落到旧版处理分支。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum CodecChoiceExtField<T> {
    /// 未携带扩展字段。
    #[default]
    Absent,
    /// 已通过校验的合法扩展载荷（装箱避免膨胀 `DisplayControlMsg` 枚举栈尺寸）。
    Valid(Box<T>),
    /// 携带了非法/损坏/未知版本扩展载荷。
    Invalid,
}

impl<T> CodecChoiceExtField<T> {
    /// 构造合法扩展载荷包装。
    pub fn valid(val: T) -> Self {
        Self::Valid(Box::new(val))
    }

    /// 序列化时是否省略（`Absent` 与 `Invalid` 均不写入线协议）。
    pub const fn is_omitted(&self) -> bool {
        !matches!(self, Self::Valid(_))
    }

    /// 若为 `Valid`，返回内部载荷引用。
    pub fn as_valid(&self) -> Option<&T> {
        match self {
            Self::Valid(v) => Some(v.as_ref()),
            Self::Absent | Self::Invalid => None,
        }
    }

    /// 是否为明确损坏/非法扩展。
    pub const fn is_invalid(&self) -> bool {
        matches!(self, Self::Invalid)
    }
}

impl<T: Serialize> Serialize for CodecChoiceExtField<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Valid(v) => v.serialize(serializer),
            Self::Absent | Self::Invalid => serializer.serialize_none(),
        }
    }
}

impl<'de, T> Deserialize<'de> for CodecChoiceExtField<T>
where
    T: for<'a> Deserialize<'a> + ValidateCodecChoiceExt,
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = serde_json::Value::deserialize(deserializer)?;
        if raw.is_null() {
            return Ok(Self::Absent);
        }
        match serde_json::from_value::<T>(raw) {
            Ok(val) if val.is_valid_ext() => Ok(Self::valid(val)),
            _ => Ok(Self::Invalid),
        }
    }
}

/// 清洗规范后端标签为长度受限的短 ASCII 标签，禁止泄漏路径或原始报错。
pub fn sanitize_backend_label(label: &str) -> Option<String> {
    let trimmed = label.trim();
    if trimmed.is_empty() {
        return None;
    }
    let clean: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(MAX_BACKEND_LABEL_BYTES)
        .collect();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

#[cfg(test)]
#[path = "codec_choice_tests.rs"]
mod codec_choice_tests;
