//! 显示控制协议与分辨率预设生成（`TOOL_CHANNEL_DISPLAY_CTRL = 5`）。
//!
//! 承载控制端与被控端之间的实时流参数能力通告（[`DisplayControlMsg::Capabilities`]）
//! 与热切换请求（[`DisplayControlMsg::SetStream`]），并按被控端主显示器宽高比生成
//! 严格等比、偶数对齐、由高到低排列的分辨率预设列表（[`build_resolution_presets`]）。
//!
//! 全模块纯安全 Rust（`#![deny(unsafe_code)]`），不依赖 Tauri 或平台 FFI，便于确定性单测。

#![deny(unsafe_code)]

pub mod codec_choice;
pub use codec_choice::{
    sanitize_backend_label, ClientCodecChoiceExt, CodecChoiceExtField, CodecChoiceMode,
    CodecOpOutcome, CodecOpResult, HostCodecChoiceExt, ValidateCodecChoiceExt,
    CODEC_CHOICE_PROTOCOL_VERSION, MAX_BACKEND_LABEL_BYTES, MAX_CODEC_EVIDENCE_ITEMS,
};

/// `TOOL_CHANNEL_DISPLAY_CTRL` 单条 JSON 载荷的最大允许字节数（对齐 `rc_session::MAX_TOOL_PAYLOAD_BYTES` = 256 KiB，
/// 保证经 `encode_display_ctrl` 编码后的载荷绝不会超过会话层单帧上限而卡死通道）。
pub const MAX_DISPLAY_CTRL_BYTES: usize = rc_session::MAX_TOOL_PAYLOAD_BYTES;
const _: () = assert!(MAX_DISPLAY_CTRL_BYTES <= rc_session::MAX_TOOL_PAYLOAD_BYTES);

/// 热切换流分辨率允许的最大宽度上限（5K / 超宽屏）。
pub const MAX_STREAM_WIDTH: u32 = 5120;

/// 热切换流分辨率允许的最大高度上限（2880）。
pub const MAX_STREAM_HEIGHT: u32 = 2880;

/// 降采样预设保留的最小宽度（像素）。
const MIN_PRESET_WIDTH: u32 = 640;

/// 降采样预设保留的最小高度（像素）。
const MIN_PRESET_HEIGHT: u32 = 360;

/// 去重与「接近原生」判定的像素容差（避免出现高度几乎一致的重复档位）。
const PRESET_PROXIMITY_PX: u32 = 24;

/// 触发高刷甜点评估与提示的最低目标帧率（fps；60fps 及以下不打扰）。
pub const HIGH_REFRESH_FPS_THRESHOLD: u32 = 90;

/// HEVC（H.265）在标准刷新率（`< 90fps`，如 60fps）下的 HiDPI 物理像素流推荐像素率上限（px/s）。
///
/// 支撑 14" MBP `3024×1964@60`（356M px/s）、16" MBP `3456×2234@60`（463M px/s）与
/// 4K `3840×2160@60`（498M px/s）1:1 Retina 无缩放直出，并统一对齐 `HEVC_HIGH_REFRESH_MAX_PIXEL_RATE`。
pub const HEVC_STANDARD_REFRESH_MAX_PIXEL_RATE: u64 = 750_000_000;

/// HEVC（H.265）在高刷（`>= 90fps`）低延迟流水线下的稳态满帧像素率上限（px/s）。
///
/// 对齐 Apple M1 Pro 真机实证：关闭 `SpatialAdaptiveQPLevel`（-47% 编码延迟）并启用 `MinAllowedFrameQP` 后，
/// `3024×1964@120`（712.7M px/s）可稳态跑满 **119+ fps / P50≈13ms** 1:1 Retina 无缩放直出，彻底消除
/// `2026×1316`（0.67×）小数缩放造成的文本糊化（21→43 dB）与子像素相移码率暴涨（15–28.5 → 4–6 Mbps）；
/// 同时保护 `3456×2234@120`（926M）与 `3840×2160@120`（995M）不致压垮硬件编码器。
pub const HEVC_HIGH_REFRESH_MAX_PIXEL_RATE: u64 = 750_000_000;

/// H.264 在低延迟双槽在途（`max_in_flight = 2`）下的推荐高刷满帧像素率上限（px/s）。
///
/// 对齐 Apple Silicon M1 Pro 实测：`1512×982@120`（178M px/s → 117.9fps）、
/// `1920×1200@120`（276M px/s → 118.3fps）均可稳态满帧；`2560×1600@120`（492M px/s → ~91fps）、
/// `3024×1964@120`（713M px/s → ~60fps）超出 H.264 满帧甜点。
pub const H264_HIGH_REFRESH_MAX_PIXEL_RATE: u64 = 280_000_000;

/// AV1 在低延迟硬件管线下的默认推荐高刷满帧像素率上限（px/s，实际由双方 [`rc_pipeline::CodecCapability::max_pixel_rate`] 裁定）。
pub const AV1_HIGH_REFRESH_MAX_PIXEL_RATE: u64 = 500_000_000;

/// 视频流编解码器选择（纯值枚举，保持 `SessionCommand: Copy` 语义）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StreamCodec {
    /// H.264 / AVC。
    H264,
    /// H.265 / HEVC。
    Hevc,
    /// AV1（需双端控制面确认 `supports_ext_codec_flags == true` 后启用）。
    Av1,
}

impl StreamCodec {
    /// 转为协议标准小写名称（`"h264"` / `"hevc"` / `"av1"`）。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::H264 => "h264",
            Self::Hevc => "hevc",
            Self::Av1 => "av1",
        }
    }

    /// 大小写不敏感解析协议编码器名称（兼容 `"h265"` / `"avc"` 别名）。
    pub fn parse_lossy(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("hevc") || trimmed.eq_ignore_ascii_case("h265") {
            Some(Self::Hevc)
        } else if trimmed.eq_ignore_ascii_case("h264") || trimmed.eq_ignore_ascii_case("avc") {
            Some(Self::H264)
        } else if trimmed.eq_ignore_ascii_case("av1") {
            Some(Self::Av1)
        } else {
            None
        }
    }

    /// 当前编码器在高刷（`>= 90fps`）下的推荐满帧像素率上限（px/s）。
    pub const fn high_refresh_max_pixel_rate(self) -> u64 {
        match self {
            Self::Hevc => HEVC_HIGH_REFRESH_MAX_PIXEL_RATE,
            Self::H264 => H264_HIGH_REFRESH_MAX_PIXEL_RATE,
            Self::Av1 => AV1_HIGH_REFRESH_MAX_PIXEL_RATE,
        }
    }

    /// 当前编码器在指定帧率下用于 HiDPI 物理像素流预算的最大像素率上限（px/s）。
    ///
    /// - `< 90fps`（如 `60fps`）时，HEVC 使用 [`HEVC_STANDARD_REFRESH_MAX_PIXEL_RATE`]（`750M px/s`），
    ///   保障 14" MBP `3024×1964@60`、16" MBP `3456×2234@60` 与 4K `3840×2160@60` 保持 1:1 Retina 锐利直出；
    /// - `>= 90fps` 时使用 [`Self::high_refresh_max_pixel_rate`]（HEVC `750M px/s`），支撑 14" MBP `3024×1964@120` 1:1 Retina 满帧同时保护 16" MBP/4K 高刷不超载。
    pub const fn hidpi_stream_max_pixel_rate(self, fps: u32) -> u64 {
        match self {
            Self::Hevc if fps < HIGH_REFRESH_FPS_THRESHOLD => HEVC_STANDARD_REFRESH_MAX_PIXEL_RATE,
            _ => self.high_refresh_max_pixel_rate(),
        }
    }
}

impl From<rc_encode::Codec> for StreamCodec {
    fn from(codec: rc_encode::Codec) -> Self {
        match codec {
            rc_encode::Codec::H264 => Self::H264,
            rc_encode::Codec::Hevc => Self::Hevc,
            rc_encode::Codec::Av1 => Self::Av1,
        }
    }
}

impl From<StreamCodec> for rc_encode::Codec {
    fn from(codec: StreamCodec) -> Self {
        match codec {
            StreamCodec::H264 => Self::H264,
            StreamCodec::Hevc => Self::Hevc,
            StreamCodec::Av1 => Self::Av1,
        }
    }
}

/// 高刷（`>= 90fps`）流参数与编码器甜点评估级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HighRefreshLevel {
    /// 当前分辨率、帧率与编码器组合位于满帧甜点内（或帧率 `< 90fps`）。
    Optimal,
    /// 当前为 H.264 且超出 H.264 高刷甜点，切至 HEVC 后可落入满帧甜点。
    SuggestHevc,
    /// 当前组合超出硬件高刷满帧甜点（即便启用 HEVC 或客户端不支持 HEVC 仍受限）。
    AboveSweetSpot,
}

/// 高刷甜点评估的机器可读原因码（供各端本地化展示文案）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HighRefreshReason {
    /// 处于高刷满帧甜点内或非高刷模式。
    Optimal,
    /// 当前 H.264 超甜点且双端均支持 HEVC，开启 HEVC 可显著提升帧率。
    H264SuggestHevc,
    /// 当前 H.264 超甜点且至少一端不支持 HEVC，建议降低分辨率。
    H264NoHevc,
    /// 当前已是 HEVC，但分辨率像素率仍高于高刷满帧甜点，建议切回甜点分辨率。
    HevcOverBudget,
}

/// 针对当前（或待切换）分辨率、帧率与编解码器的高刷预期管理评估结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct HighRefreshAdvisory {
    /// 评估级别（`optimal` / `suggest_hevc` / `above_sweet_spot`）。
    pub level: HighRefreshLevel,
    /// 机器可读原因码。
    pub reason: HighRefreshReason,
    /// 是否可立即向被控端请求切换至 HEVC（当前为 H.264 且双端均支持 HEVC）。
    pub can_enable_hevc: bool,
    /// 推荐的高刷满帧分辨率宽度（像素，`Optimal` 时为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_width: Option<u32>,
    /// 推荐的高刷满帧分辨率高度（像素，`Optimal` 时为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_height: Option<u32>,
}

impl Default for HighRefreshAdvisory {
    fn default() -> Self {
        Self {
            level: HighRefreshLevel::Optimal,
            reason: HighRefreshReason::Optimal,
            can_enable_hevc: false,
            recommended_width: None,
            recommended_height: None,
        }
    }
}

fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn default_true_bool() -> bool {
    true
}

/// 一条可供前端分辨率菜单展示的等比分辨率预设。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DisplayPreset {
    /// 预设画面宽度（像素，偶数对齐）。
    pub width: u32,
    /// 预设画面高度（像素，偶数对齐）。
    pub height: u32,
    /// 菜单展示标签（如 `"1512×982 (HiDPI)"` 或 `"1280×800"`）。
    pub label: String,
    /// 是否为被控端显示器原生逻辑分辨率。
    pub is_native: bool,
    /// 是否为 macOS HiDPI / Retina 缩放模式。
    #[serde(default)]
    pub is_hidpi: bool,
}

/// 一台被控端显示器（物理屏或虚拟屏）的摘要描述。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DisplayDescriptor {
    /// 平台显示器唯一标识（macOS `CGDirectDisplayID`）。
    pub id: u32,
    /// 可读展示名称（如 `"显示屏1 (Built-in Retina Display)"` 或 `"虚拟显示屏 2"`）。
    pub name: String,
    /// 当前逻辑宽度（像素/点）。
    pub width: u32,
    /// 当前逻辑高度（像素/点）。
    pub height: u32,
    /// 是否为主显示器。
    #[serde(default)]
    pub is_main: bool,
    /// 是否为本会话创建的虚拟显示器。
    #[serde(default)]
    pub is_virtual: bool,
}

/// 自动脱敏的敏感字符串包装类型：JSON 序列化/反序列化透明，但 `Debug` 固定输出 `"[REDACTED]"`，
/// 防止系统密码经 `{:?}` 诊断日志泄漏；析构时自动通过 `zeroize` 擦除底层内存。
#[derive(Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct RedactedSecret(pub String);

impl RedactedSecret {
    /// 将内部密码零拷贝移入 [`zeroize::Zeroizing<String>`]，同时在 `self` 析构前清零原字段。
    pub fn into_zeroizing(mut self) -> zeroize::Zeroizing<String> {
        zeroize::Zeroizing::new(std::mem::take(&mut self.0))
    }
}

impl Drop for RedactedSecret {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

impl std::fmt::Debug for RedactedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// 远程密码解锁桌面成功后立即挂起的物理防窥配置。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DesktopUnlockPrivacyConfig {
    /// 目标防窥模式（`"privacy"` 或 `"black"`）。
    pub mode: String,
    /// 内置预设 ID（`"preset-1"`..`"preset-6"` 或 `"custom"`）。
    #[serde(default)]
    pub preset: String,
    /// 当 `preset == "custom"` 时的自定义图片 Base64。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_image_base64: Option<String>,
}

/// 经 `TOOL_CHANNEL_DISPLAY_CTRL`（可靠 Stream A）双向传递的显示控制消息。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DisplayControlMsg {
    /// 被控端 → 控制端：通告当前生效分辨率/帧率以及原生/最高显示能力。
    Capabilities {
        /// 当前生效流宽度（像素）。
        current_width: u32,
        /// 当前生效流高度（像素）。
        current_height: u32,
        /// 当前生效帧率（fps）。
        current_fps: u32,
        /// 被控端主显示器原生逻辑宽度（像素）。
        native_width: u32,
        /// 被控端主显示器原生逻辑高度（像素）。
        native_height: u32,
        /// 被控端允许的最高输出宽度（Retina 物理像素或能力上界，封顶 3840）。
        max_width: u32,
        /// 被控端允许的最高输出高度（Retina 物理像素或能力上界，封顶 2160）。
        max_height: u32,
        /// 被控端支持的最高帧率（fps）。
        max_fps: u32,
        /// 被控端权威计算或上报的可选分辨率预设列表（为空时由控制端按原生宽高比回退生成）。
        #[serde(default)]
        presets: Vec<DisplayPreset>,
        /// 当前生效视频编码器（`"hevc"` / `"h264"` / `"av1"`；旧版被控端未上报时为 `None`）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        current_codec: Option<String>,
        /// 被控端支持的硬件视频编码器列表（如 `["av1", "hevc", "h264"]`；旧版未上报时为空）。
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        supported_codecs: Vec<String>,
        /// 被控端非对称编码能力明细（旧版未上报时为空，零破坏兼容）。
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        encode_caps: Vec<rc_pipeline::CodecCapability>,
        /// 被控端非对称解码能力明细（旧版未上报时为空，零破坏兼容）。
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        decode_caps: Vec<rc_pipeline::CodecCapability>,
        /// 被控端静帧无损细化能力（旧版未上报时为 `None`）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        refinement_caps: Option<rc_pipeline::RefinementCapability>,
        /// 被控端是否支持 32B 媒体头扩展 codec 位（`HeaderFlags::CODEC_EXT` / `bit5`；旧版缺省为 `false`）。
        #[serde(default)]
        supports_ext_codec_flags: bool,
        /// 被控端当前权威编解码代次（供控制端上报 `CodecDecodeFailed` 精确匹配、忽略陈旧回声；旧版缺省为 `0`）。
        #[serde(default, skip_serializing_if = "is_zero_u64")]
        codec_generation: u64,
        /// 被控端当前静止无损补帧流纪元号（切分辨率/切显示器/重连时递增，供控制端 `StillRefineReceiver` 精确同步；旧版缺省为 `0`）。
        #[serde(default, skip_serializing_if = "is_zero_u64")]
        still_stream_epoch: u64,
        /// 被控端是否支持像素级连续滚轮（`rc_input::InputEvent::MouseWheelPixel`；旧版缺省为 `false`）。
        #[serde(default)]
        supports_pixel_scroll: bool,
        /// 被控端是否支持接收控制端元数据 `ControllerMeta`（`0x16`；旧版缺省为 `false`）。
        #[serde(default)]
        supports_controller_meta: bool,
        /// 当前生效显示器逻辑宽度（px/pt，如 `1512`）。
        #[serde(default, skip_serializing_if = "is_zero_u32")]
        display_width: u32,
        /// 当前生效显示器逻辑高度（px/pt，如 `982`）。
        #[serde(default, skip_serializing_if = "is_zero_u32")]
        display_height: u32,
        /// 当前生效显示器是否处于 HiDPI 模式（`backing > logical`）。
        #[serde(default)]
        display_hidpi: bool,
        /// 算力自适应降档原因码（`"encode_overload_fps"` / `"encode_overload_res"`；未降档或旧端未上报时为 `None`）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        adaptive_reason: Option<String>,
        /// 自适应降档前原始请求的视频宽度（像素；未降档或旧端未上报时为 `None`）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        requested_width: Option<u32>,
        /// 自适应降档前原始请求的视频高度（像素；未降档或旧端未上报时为 `None`）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        requested_height: Option<u32>,
        /// 自适应降档前原始请求的帧率（fps；未降档或旧端未上报时为 `None`）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        requested_fps: Option<u32>,
        /// 被控端当前屏幕采集方式规范简短标签（如 `"SCK"` / `"DXGI"` / `"Fake"`；旧版被控端未上报时为 `None`）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capture_backend: Option<String>,
        /// 被控端当前生效视频编码器是否使用硬件加速（`true` = 硬编、`false` = 软编；旧版被控端未上报时为 `None`）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        encoder_hardware: Option<bool>,
        /// 被控端是否支持单应用无缝窗口模式（`LoginWindow` 阶段恒为 `false`；旧端缺省为 `false`）。
        #[serde(default)]
        supports_window_mode: bool,
        /// 被控端允许的最大并发窗口视频流数（macOS 上报 `8`；旧端缺省为 `0`）。
        #[serde(default, skip_serializing_if = "is_zero_u8")]
        max_window_streams: u8,
        /// 被控端是否支持 Stream B `0x08 UnicodeText` 本地 IME 文本直打（旧端缺省为 `false`）。
        #[serde(default)]
        supports_unicode_text_input: bool,
        /// 被控端是否支持单应用独立音频采集（旧端缺省为 `false`）。
        #[serde(default)]
        supports_app_audio: bool,
        /// 被控端是否支持系统通知横幅与未读红点角标同步（旧端缺省为 `false`）。
        #[serde(default)]
        supports_window_notifications: bool,
        /// 被控端是否支持窗口内双向文件拖放（`TOOL_CHANNEL_FILE` `0x10..=0x13`；旧端缺省为 `false`）。
        #[serde(default)]
        supports_window_file_drop: bool,
        /// 被控端是否支持窗口模式隔离 2× HiDPI 虚拟显示器（`Some(true)` = 明确支持、`Some(false)` = 明确不支持如当前 Windows、旧端缺省为 `None`）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        supports_window_virtual_display: Option<bool>,
        /// 端到端 `codec_choice_v1` 扩展协商与权威状态快照（旧端省略）。
        #[serde(default, skip_serializing_if = "CodecChoiceExtField::is_omitted")]
        codec_choice_v1: CodecChoiceExtField<HostCodecChoiceExt>,
        /// 被控端是否支持 32-bit 媒体时钟跨 71.58 分钟连续回绕（双端均声明为 `true` 时禁用 70 分钟 `Bye(Refresh)`；旧端缺省为 `false`）。
        #[serde(default)]
        supports_clock_wrap: bool,
        /// 被控端是否支持控制端预录入密码在线校验（`VerifySystemPasswordRequest`；旧版被控端缺省为 `false`）。
        #[serde(default)]
        supports_password_verify: bool,
    },
    /// 控制端 → 被控端：握手入流后上报本端非对称解码能力、细化能力、选型偏好与扩展包头位支持标志。
    ClientMediaCaps {
        /// 控制端解码能力清单。
        #[serde(default)]
        decode_caps: Vec<rc_pipeline::CodecCapability>,
        /// 控制端静帧无损细化接收能力。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        refinement_caps: Option<rc_pipeline::RefinementCapability>,
        /// 用户编解码选型偏好模式。
        #[serde(default)]
        pref: crate::codec_selector::CodecSelectionPref,
        /// 控制端是否支持解析 32B 媒体头扩展 codec 位（`HeaderFlags::CODEC_EXT` / `bit5`）。
        #[serde(default)]
        supports_ext_codec_flags: bool,
        /// 控制端是否支持单应用无缝窗口模式（旧端缺省为 `false`）。
        #[serde(default)]
        supports_window_mode: bool,
        /// 控制端允许的最大并发窗口视频流数（旧端缺省为 `0`）。
        #[serde(default, skip_serializing_if = "is_zero_u8")]
        max_window_streams: u8,
        /// 控制端是否支持发送 Stream B `0x08 UnicodeText`（旧端缺省为 `false`）。
        #[serde(default)]
        supports_unicode_text_input: bool,
        /// 控制端是否支持接收单应用独立音频（旧端缺省为 `false`）。
        #[serde(default)]
        supports_app_audio: bool,
        /// 控制端是否支持接收系统通知横幅与未读红点角标（旧端缺省为 `false`）。
        #[serde(default)]
        supports_window_notifications: bool,
        /// 控制端是否支持窗口内双向文件拖放（旧端缺省为 `false`）。
        #[serde(default)]
        supports_window_file_drop: bool,
        /// 端到端 `codec_choice_v1` 控制端回显、激活边界与解码依据（旧端省略）。
        #[serde(default, skip_serializing_if = "CodecChoiceExtField::is_omitted")]
        codec_choice_v1: CodecChoiceExtField<ClientCodecChoiceExt>,
        /// 控制端是否支持 32-bit 媒体时钟跨 71.58 分钟连续回绕（旧端缺省为 `false`）。
        #[serde(default)]
        supports_clock_wrap: bool,
        /// 控制端期望的初始鼠标模式（仅非默认模式 `"remote"` / `"local"`；旧端或缺省省略为 `None`），
        /// 供被控端在首次构建桌面视频管线前同步 `shows_cursor`，避免首连二次重建编码器。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        initial_mouse_mode: Option<String>,
    },
    /// 控制端 → 被控端：`tools_only`（纯终端/文件/端口转发）会话在不发送 `ClientMediaCaps` 时单独声明 32-bit 时钟回绕支持（旧端自动忽略）。
    ClientClockWrapCaps {
        /// 控制端是否支持 32-bit 媒体时钟连续回绕。
        #[serde(default)]
        supports_clock_wrap: bool,
    },
    /// 控制端 → 被控端：新版 `codec_choice_v1` 编解码选择请求（仅在双向激活后发送）。
    CodecChoice {
        /// 连接级非零作用域标识。
        scope: u64,
        /// 控制端单调非零请求号。
        request_id: u64,
        /// 本次请求依赖的控制端解码依据修订号。
        decode_caps_rev: u64,
        /// 自动或手动模式。
        mode: CodecChoiceMode,
        /// 手动模式下的目标编解码格式。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codec: Option<rc_encode::Codec>,
    },
    /// 控制端 → 被控端：新版 `codec_choice_v1` 带归属解码失败上报（仅在双向激活后发送）。
    CodecChoiceFailure {
        /// 连接级非零作用域标识。
        scope: u64,
        /// 失败视频流 ID（`0` = 主桌面流）。
        stream_id: u16,
        /// 触发失败的桌面帧序号。
        frame_seq: u64,
        /// 触发失败的编码格式。
        codec: rc_encode::Codec,
        /// 有限失败原因枚举。
        #[serde(default)]
        reason: rc_pipeline::CodecRestrictionReason,
    },
    /// 控制端 → 被控端：上报当前代次编解码器解码/热切失败，触发被控端熔断并无黑屏顺延下一档。
    CodecDecodeFailed {
        /// 失败的编解码器名称（`"av1"` / `"hevc"` / `"h264"`）。
        codec: String,
        /// 对应的被控端编解码代次（与被控端当前代次不匹配时视为过期消息忽略）。
        generation: u64,
        /// 失败原因诊断信息。
        #[serde(default)]
        reason: String,
    },
    /// 控制端 → 被控端：请求热切换视频流的分辨率与帧率（可选附带目标编解码器实现单次原子重建）。
    SetStream {
        /// 目标视频宽度（像素；`0` 表示保持当前分辨率）。
        width: u32,
        /// 目标视频高度（像素；`0` 表示保持当前分辨率）。
        height: u32,
        /// 目标帧率（fps；`0` 表示保持当前帧率）。
        fps: u32,
        /// 可选目标编解码器（`"hevc"` / `"h264"`；旧版控制端不发送时保持当前编解码器）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codec: Option<String>,
    },
    /// 控制端 → 被控端：请求切换或协商视频编解码器（如 `"hevc"` / `"h264"`）。
    SetCodec {
        /// 目标编解码器名称（`"hevc"` 或 `"h264"`）。
        codec: String,
    },
    /// 被控端 → 控制端：推送当前桌面壁纸缩略图（JPEG/PNG Base64）。
    Wallpaper {
        /// MIME 类型（如 `"image/jpeg"` 或 `"image/png"`）。
        mime: String,
        /// Base64 编码的图片字节数据。
        data_base64: String,
    },
    /// 控制端 → 被控端：请求立即锁定被控端屏幕。
    LockScreen,
    /// 控制端 → 被控端：设置防窥模式（`"off"` / `"privacy"` / `"black"`）及屏保主题/自定义图片。
    SetPrivacyMode {
        /// 防窥模式（`"off"` | `"privacy"` | `"black"`）。
        mode: String,
        /// 内置预设 ID（如 `"preset-1"` .. `"preset-6"` 或 `"custom"`）。
        #[serde(default)]
        preset: String,
        /// 自定义屏保图片的 Base64 载荷（JPEG/PNG，仅 `preset == "custom"` 时传递）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        custom_image_base64: Option<String>,
    },
    /// 被控端 → 控制端：回传当前生效的防窥模式状态。
    PrivacyState {
        /// 当前生效防窥模式（`"off"` | `"privacy"` | `"black"`）。
        mode: String,
        /// 当前生效预设 ID。
        #[serde(default)]
        preset: String,
        /// 当前被控端是否支持物理隐私幕布。
        #[serde(default)]
        supported: bool,
    },
    /// 控制端 → 被控端：控制被控端本机扬声器静音与退出时是否恢复。
    SetHostMute {
        /// `true` = 静音被控端本机扬声器；`false` = 取消静音。
        muted: bool,
        /// 远控结束时是否自动恢复被控端原始声音状态。
        #[serde(default)]
        restore_on_exit: bool,
    },
    /// 被控端 → 控制端：回传被控端本机静音状态。
    HostMuteState {
        /// 当前被控端是否处于静音态。
        muted: bool,
        /// 当前被控端是否支持系统静音控制。
        #[serde(default)]
        supported: bool,
    },
    /// 控制端 → 被控端：设置鼠标模式（`"smart"` / `"remote"` / `"local"`）。
    SetMouseMode {
        /// 目标鼠标模式。
        mode: String,
    },
    /// 被控端 → 控制端：回传当前生效鼠标模式。
    MouseModeState {
        /// 生效鼠标模式。
        mode: String,
    },
    /// 被控端 → 控制端：智能鼠标模式下推送当前宿主光标可见性与形状位图（新形状仅在 `shape_id` 变更时携带 `bgra_b64`；旧端自动忽略）。
    CursorShapeUpdate {
        /// 光标当前是否可见。
        #[serde(default)]
        visible: bool,
        /// 形状唯一标识（由宿主端按形状内容哈希/自增 ID 生成，同 ID 不重复传像素）。
        #[serde(default)]
        shape_id: u64,
        /// 形状宽度（像素）。
        #[serde(default)]
        width: u32,
        /// 形状高度（像素）。
        #[serde(default)]
        height: u32,
        /// 热点 X 偏移（像素）。
        #[serde(default)]
        hotspot_x: i32,
        /// 热点 Y 偏移（像素）。
        #[serde(default)]
        hotspot_y: i32,
        /// 位图相对逻辑点尺寸的缩放百分比（`0` 表示旧端未上报，`100` = 1×，`200` = 2× Retina）。
        #[serde(default, skip_serializing_if = "is_zero_u16")]
        scale_pct: u16,
        /// Base64 编码的 BGRA8 直通 alpha 像素数据（`width * height * 4` 字节；同 `shape_id` 复用时可省略为 `None`）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bgra_b64: Option<String>,
    },
    /// 控制端 → 被控端：请求刷新全部可用显示器（物理屏 + 虚拟屏）列表。
    ListDisplays,
    /// 被控端 → 控制端：推送全部可用显示器列表及当前正在采集的显示器 ID。
    DisplaysState {
        /// 可用显示器列表。
        #[serde(default)]
        displays: Vec<DisplayDescriptor>,
        /// 当前正在采集的显示器 ID。
        active_display_id: u32,
    },
    /// 控制端 → 被控端：切换当前采集与输入映射的目标显示器。
    SwitchDisplay {
        /// 目标显示器 ID。
        display_id: u32,
    },
    /// 控制端 → 被控端：创建一个新的虚拟显示器并可选切换至该屏。
    CreateVirtualDisplay {
        /// 期望逻辑宽度（像素）。
        width: u32,
        /// 期望逻辑高度（像素）。
        height: u32,
        /// 是否启用 HiDPI 2x 模式。
        #[serde(default)]
        hidpi: bool,
    },
    /// 控制端 → 被控端：销毁一个由本会话创建的虚拟显示器。
    RemoveVirtualDisplay {
        /// 待销毁的虚拟显示器 ID。
        display_id: u32,
    },
    /// 被控端 → 控制端：虚拟显示器创建或切换失败提示。
    VirtualDisplayError {
        /// 人类可读错误原因。
        message: String,
    },
    /// 被控端 → 控制端：上报当前应用版本、架构、更新能力与是否为同账号自控会话。
    HostVersionInfo {
        /// 当前应用版本号（如 `"0.1.9"`）。
        version: String,
        /// 当前 CPU 架构（如 `"arm64"` / `"x86_64"`）。
        arch: String,
        /// 当前操作系统（如 `"macos"`）。
        os: String,
        /// 是否具备自更新能力。
        #[serde(default)]
        update_capable: bool,
        /// 当前会话是否经 `OwnerTicket` 验证为同账号本人自控（仅 `true` 允许远程更新）。
        #[serde(default)]
        is_owner_session: bool,
        /// 是否已安装系统级后台服务（安装时支持免密替换与重启）。
        #[serde(default)]
        service_installed: bool,
    },
    /// 控制端 → 被控端：经控制端用户确认后，触发被控端执行远程更新（仅同账号本人自控放行）。
    UpdateTrigger {
        /// 目标版本号（如 `"0.1.10"`）。
        target_version: String,
        /// 原始 `https://` 安装包下载地址。
        download_url: String,
        /// 预期 64 位小写 SHA-256 摘要。
        expected_sha256: String,
        /// 安全文件名（如 `"RabbitControl-0.1.10-arm64.dmg"`）。
        asset_name: String,
        /// 可选镜像加速前缀。
        #[serde(default)]
        mirror_url: String,
        /// 被控端直连下载失败时是否允许回退至控制端中转推送安装包。
        #[serde(default)]
        relay_fallback_allowed: bool,
        /// 控制端单调递增的更新请求编号（`0` 表示兼容旧端未携带），用于隔离跨重试/跨 RTT 的陈旧状态回声。
        #[serde(default, skip_serializing_if = "is_zero_u64")]
        request_id: u64,
    },
    /// 控制端 → 被控端：取消正在进行的远程更新下载或中转。
    UpdateCancel,
    /// 被控端 → 控制端：上报远程更新的实时阶段、进度或错误（以及是否请求控制端中转推送）。
    UpdateStatus {
        /// 当前更新阶段。
        stage: crate::updater::UpdateStage,
        /// 进度百分比（`0..=100`）。
        #[serde(default)]
        progress_pct: u8,
        /// 已下载/已接收字节数。
        #[serde(default)]
        downloaded_bytes: u64,
        /// 总字节数。
        #[serde(default)]
        total_bytes: u64,
        /// 目标版本号。
        #[serde(default)]
        target_version: String,
        /// 可读状态说明。
        #[serde(default)]
        message: String,
        /// 为 `true` 时表示被控端直连下载失败，请求控制端代为下载并推送 DMG 分块。
        #[serde(default)]
        need_controller_relay: bool,
        /// 失败时的错误原因。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        /// 回显对应 `UpdateTrigger.request_id`（`0` 表示旧端或无特定请求上下文）。
        #[serde(default, skip_serializing_if = "is_zero_u64")]
        request_id: u64,
    },
    /// 控制端 → 被控端：开始中转推送校验后的安装包分块。
    UpdateChunkBegin {
        /// 目标版本号。
        target_version: String,
        /// 安全文件名。
        asset_name: String,
        /// 总字节大小（必须 `1..=MAX_UPDATE_PACKAGE_BYTES`）。
        total_bytes: u64,
        /// 预期 64 位小写 SHA-256 摘要。
        expected_sha256: String,
    },
    /// 控制端 → 被控端：中转推送单个安装包数据块（Base64，单块原始 ≤ 64 KiB）。
    UpdateChunkData {
        /// 当前分块在安装包中的字节偏移量（严格单调顺序写入）。
        offset: u64,
        /// Base64 编码的原始分块字节。
        data_base64: String,
    },
    /// 被控端 → 控制端：确认已落盘至 `next_offset`，驱动滑动窗口流控。
    UpdateChunkAck {
        /// 下一个期望接收的字节偏移量。
        next_offset: u64,
    },
    /// 控制端 → 被控端：安装包全部分块推送完成，请求校验 SHA-256 与签名并安装。
    UpdateChunkEnd,
    /// 控制端 → 被控端：中止中转推送并清理临时文件。
    UpdateChunkAbort {
        /// 中止原因说明。
        #[serde(default)]
        reason: String,
    },
    /// 被控端 → 控制端：通告被控端锁屏状态与屏幕采集挂起状态。
    HostScreenState {
        /// 被控端当前是否处于系统锁屏界面。
        #[serde(default)]
        locked: bool,
        /// 被控端屏幕采集当前是否处于挂起/待恢复态。
        #[serde(default)]
        capture_suspended: bool,
        /// 被控端当前是否处于登录前界面（如 macOS `LoginWindow`）。
        #[serde(default)]
        login_window: bool,
        /// 当前被控端系统登录用户名（Aqua 锁屏展示用，LoginWindow 阶段可能为 `None`）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        /// 被控端当前是否具备通过密码直接解锁物理桌面的平台能力（如 macOS 已授辅助功能权限）。
        #[serde(default)]
        supports_desktop_unlock: bool,
        /// 被控端当前是否无任何活动显示输出且无法自动创建虚拟屏（显示器断电/断开且未装驱动等）。
        #[serde(default)]
        no_display_output: bool,
        /// `no_display_output == true` 时附带的可读原因与操作引导文案。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        no_display_hint: Option<String>,
    },
    /// 控制端 → 被控端：请求暂停或恢复视频采集与编码（用于纯工具模式省电与降带宽）。
    SetMediaPaused {
        /// `true` = 暂停视频采集与编码；`false` = 恢复视频流。
        #[serde(default)]
        paused: bool,
    },
    /// 被控端 → 控制端：确认当前媒体暂停状态。
    MediaState {
        /// 当前媒体管线是否处于暂停状态。
        #[serde(default)]
        paused: bool,
    },
    /// 被控端 → 控制端：通告当前会话生效的工具通道权限（W2 文件传输 / W3 终端 / W4 端口映射）。
    ToolPermissionsState {
        /// 是否允许使用 W2 文件传输通道。
        #[serde(default = "default_true_bool")]
        allow_file_transfer: bool,
        /// 是否允许使用 W3 远程终端通道。
        #[serde(default = "default_true_bool")]
        allow_terminal: bool,
        /// 是否允许使用 W4 端口映射通道。
        #[serde(default = "default_true_bool")]
        allow_port_map: bool,
    },
    /// 被控端 → 控制端：通知对端某工具复用子通道请求因权限策略被拒绝。
    ToolPermissionDenied {
        /// 被拒绝的工具复用子通道号（例如 `TOOL_CHANNEL_FILE`）。
        channel: u8,
        /// 可选补充原因说明。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// 被控端 → 控制端：推送单个静止无损细化 Tile 补丁（仅双端 `refinement_caps.supported == true` 且模式允许时发送；老端 `decode_display_ctrl` 自动忽略不报错）。
    StillTileRefine {
        /// 所属视频流纪元号（切分辨率/切显示器/重连时递增）。
        stream_epoch: u64,
        /// 补丁所基于的动态帧序号（防接收端画面倒退）。
        base_frame_seq: u64,
        /// Tile 左上角 X 坐标（像素）。
        x: u32,
        /// Tile 左上角 Y 坐标（像素）。
        y: u32,
        /// Tile 宽度（像素）。
        width: u32,
        /// Tile 高度（像素）。
        height: u32,
        /// 像素格式标识（`"bgra8"` / `"rgba8"`）。
        format: String,
        /// 无损编解码器标识（`"qoi"`）。
        codec: String,
        /// Base64 编码的压缩 Tile 载荷（原始压缩字节 `<= 24 KiB`）。
        data_base64: String,
    },
    /// 控制端 → 被控端：运行期动态开关静止无损补帧增强。
    StillRefineConfig {
        /// `true` = 开启静止无损增强；`false` = 立即暂停并清空待发队列。
        #[serde(default = "default_true_bool")]
        enabled: bool,
    },
    /// 被控端 → 控制端：通告本人远程终端的锁屏系统密码校验状态。
    TerminalLockState {
        /// 当前会话是否要求先完成一次系统密码校验方可使用终端。
        #[serde(default)]
        required: bool,
        /// 当前会话是否已完成终端安全校验（或本轮未锁屏无需校验）。
        #[serde(default)]
        unlocked: bool,
        /// 当前被控端系统登录用户名（脱敏展示用，如 `"yii"`）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        /// 若触发防爆破退避冷却，剩余需等待秒数。
        #[serde(default)]
        retry_after_secs: u32,
    },
    /// 控制端 → 被控端：提交被控端系统登录密码以开启锁屏下的远程终端（仅校验密码，不解锁物理屏幕）。
    TerminalUnlockRequest {
        /// 被控端系统登录密码（`Debug` 自动脱敏）。
        password: RedactedSecret,
        /// 可选指定系统用户名（主要用于 `LoginWindow` 阶段）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
    },
    /// 被控端 → 控制端：返回远程终端系统密码校验结果。
    TerminalUnlockResult {
        /// 校验是否通过。
        #[serde(default)]
        ok: bool,
        /// 校验失败时的可读错误信息。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        /// 若触发防爆破退避冷却，剩余需等待秒数。
        #[serde(default)]
        retry_after_secs: u32,
    },
    /// 控制端 → 被控端（仅限本人账号自控）：提交被控端系统登录密码以直接解锁物理桌面。
    DesktopUnlockRequest {
        /// 被控端系统登录密码（`Debug` 自动脱敏）。
        password: RedactedSecret,
        /// 可选指定系统用户名（主要用于 `LoginWindow` 阶段）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        /// 可选：解锁成功后在被控端立即开启的物理防窥配置（最小化物理屏暴露窗口）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        privacy_after_unlock: Option<DesktopUnlockPrivacyConfig>,
    },
    /// 被控端 → 控制端：返回远程密码解锁物理桌面的执行结果。
    DesktopUnlockResult {
        /// 是否解锁成功（含原本已处于未锁屏状态的幂等短路）。
        #[serde(default)]
        ok: bool,
        /// 收到请求时桌面是否已处于未锁屏态（未触发密码校验与键击注入，客户端绝不得凭此保存密码）。
        #[serde(default)]
        already_unlocked: bool,
        /// 本次失败是否由 OpenDirectory / 系统认证明确判定为密码错误（客户端仅凭此删除过期钥匙串密码）。
        #[serde(default)]
        invalid_password: bool,
        /// 失败时的可读错误信息。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        /// 若触发防爆破退避冷却，剩余需等待秒数。
        #[serde(default)]
        retry_after_secs: u32,
    },
    /// 控制端 → 被控端（仅限本人账号自控）：取消在途的远程密码解锁桌面任务（立即中断逐字键击注入）。
    DesktopUnlockCancel,
    /// 控制端 → 被控端（仅限本人账号自控）：在线预校验系统登录密码真伪（绝不唤醒屏幕或注入键盘）。
    VerifySystemPasswordRequest {
        /// 待校验的被控端系统登录密码（`Debug` 自动脱敏）。
        password: RedactedSecret,
        /// 可选指定系统用户名。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
    },
    /// 被控端 → 控制端：返回在线系统密码预校验结果。
    VerifySystemPasswordResult {
        /// 校验是否通过。
        #[serde(default)]
        ok: bool,
        /// 失败是否由系统密码明确不匹配导致。
        #[serde(default)]
        invalid_password: bool,
        /// 失败时的可读错误信息。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        /// 若触发防爆破退避冷却，剩余需等待秒数。
        #[serde(default)]
        retry_after_secs: u32,
    },
    /// 控制端 → 被控端：请求枚举被控端可供拉窗的应用程序元数据列表（不含图标载荷）。
    WindowListAppsReq,
    /// 被控端 → 控制端：返回应用程序元数据与 `icon_hash` 列表（图标经 `WindowGetAppIconsReq` 分批拉取）。
    WindowListAppsResp {
        /// 应用元数据清单。
        #[serde(default)]
        apps: Vec<RemoteAppInfo>,
    },
    /// 控制端 → 被控端：按 `app_id` 列表分批拉取静态应用图标（每批 `<= MAX_APP_ICONS_PER_REQUEST` = 8）。
    WindowGetAppIconsReq {
        /// 待拉取图标的应用 ID 列表。
        #[serde(default)]
        app_ids: Vec<String>,
    },
    /// 被控端 → 控制端：返回一批 `128×128` PNG Base64 应用图标（单包建议 `<= 160 KiB`）。
    WindowGetAppIconsResp {
        /// 图标载荷清单。
        #[serde(default)]
        icons: Vec<RemoteAppIcon>,
    },
    /// 被控端 → 控制端：单窗推送 Helper/小程序剥离背景后的动态 Dock 图标（`128×128` PNG Base64）。
    WindowLiveIconResp {
        /// 目标窗口 ID。
        window_id: u32,
        /// 所属应用 ID。
        app_id: String,
        /// 动态图标内容哈希（与 `WindowTopologyItem::live_icon_hash` 对应）。
        live_icon_hash: String,
        /// MIME 类型（通常 `"image/png"`）。
        #[serde(default)]
        mime: String,
        /// Base64 编码的 PNG 图标字节。
        png_base64: String,
    },
    /// 控制端 → 被控端：请求启动或拉取指定应用的窗口流。
    WindowOpenAppReq {
        /// 目标应用 ID。
        app_id: String,
        /// 期望的宿主机窗口采集显示方案（默认物理屏直采）。
        #[serde(default)]
        display_scheme: WindowDisplaySchemeMode,
    },
    /// 被控端 → 控制端：返回打开/共享指定应用的结果及初始窗口拓扑列表。
    WindowOpenAppResp {
        /// 目标应用 ID。
        app_id: String,
        /// 是否成功开启共享。
        #[serde(default)]
        ok: bool,
        /// 失败时的可读错误原因。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        /// 当前已打开的窗口拓扑项列表。
        #[serde(default)]
        windows: Vec<WindowTopologyItem>,
    },
    /// 控制端 → 被控端：请求安全关闭单个远端窗口（受 `watch_only` 门控）。
    WindowCloseReq {
        /// 待关闭远端窗口 ID。
        window_id: u32,
    },
    /// 控制端 → 被控端：停止共享指定应用的全部窗口（可选通知被控端优雅退出该应用）。
    WindowCloseAppReq {
        /// 目标应用 ID。
        app_id: String,
        /// 是否同时请求退出被控端对应应用进程（默认 `false`，仅停止共享窗口流）。
        #[serde(default)]
        quit_app: bool,
    },
    /// 被控端 → 控制端：权威推送当前所有共享窗口的最新拓扑快照（含主窗、次级窗、弹窗与四态状态）。
    WindowTopologyUpdate {
        /// 单调递增的拓扑修订版本号（控制端据此忽略陈旧乱序快照）。
        revision: u64,
        /// 当前共享窗口全量快照。
        #[serde(default)]
        windows: Vec<WindowTopologyItem>,
    },
    /// 控制端 → 被控端：请求经 AX/窗口 API 调整远端窗口逻辑尺寸及可选位置（最小 `160×120`）。
    WindowResizeReq {
        /// 目标远端窗口 ID。
        window_id: u32,
        /// 目标逻辑宽度（点）。
        width: u32,
        /// 目标逻辑高度（点）。
        height: u32,
        /// 可选目标左上角逻辑 X（点）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        x: Option<i32>,
        /// 可选目标左上角逻辑 Y（点）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        y: Option<i32>,
    },
    /// 控制端 → 被控端：请求前置聚焦指定远端窗口，并同步切换焦点码率权重。
    WindowFocusReq {
        /// 目标远端窗口 ID。
        window_id: u32,
    },
    /// 控制端 → 被控端：动态控制单应用远程音频开关、采集范围与宿主静音策略。
    WindowAudioControl {
        /// 是否开启远程单应用音频推送。
        #[serde(default)]
        enabled: bool,
        /// 是否静音被控端对应应用/宿主本地发声。
        #[serde(default)]
        mute_host: bool,
        /// 音频采集范围模式。
        #[serde(default)]
        mode: WindowAudioMode,
    },
    /// 控制端 → 被控端：切换窗口采集显示方案（物理屏直采 vs 虚拟屏隔离）或一键将虚拟屏窗口救回主屏。
    WindowDisplayScheme {
        /// 目标显示方案。
        #[serde(default)]
        scheme: WindowDisplaySchemeMode,
        /// 为 `true` 时立即将所有共享窗口救回主物理屏并释放隔离虚拟屏。
        #[serde(default)]
        rescue_to_main: bool,
    },
    /// 控制端 → 被控端：请求指定窗口流（`stream_id = 1..=255`）立即发送 IDR 关键帧（修复 C-P0-5）。
    WindowRequestIdr {
        /// 目标窗口媒体流标识（`MediaHeader.layer_id`，`1..=255`）。
        stream_id: u8,
        /// 触发原因码（对齐 `IdrReason` 线编码）。
        #[serde(default)]
        reason: u8,
    },
    /// 被控端 → 控制端：与 [`Self::WindowRequestIdr`] 严格配对的确认应答，同 tick 回传最新发出或待发 IDR 帧号（根治 C-P0-5 `InFlight` 死锁）。
    WindowIdrAck {
        /// 目标窗口媒体流标识（`1..=255`）。
        stream_id: u8,
        /// 被控端为该窗口流发出的 IDR 帧序号（连接级全局单调 `frame_seq`）。
        frame_seq: u64,
    },
    /// 被控端 → 控制端：推送被控端捕获的共享应用系统通知横幅（供控制端本地推送并支持点击抢焦）。
    WindowNotificationEvent {
        /// 来源应用 ID。
        app_id: String,
        /// 可选关联窗口 ID（点击通知优先聚焦该窗口）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        window_id: Option<u32>,
        /// 通知标题。
        #[serde(default)]
        title: String,
        /// 可选副标题。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subtitle: Option<String>,
        /// 通知正文。
        #[serde(default)]
        body: String,
        /// 清洗时间戳后的边沿去重指纹。
        #[serde(default)]
        fingerprint: String,
        /// 捕获时刻 UNIX 毫秒时间戳（`0` 表示未上报）。
        #[serde(default, skip_serializing_if = "is_zero_u64")]
        timestamp_ms: u64,
    },
    /// 被控端 → 控制端：同步共享应用在 Dock 上的未读红点角标文案或计数。
    WindowBadgeUpdate {
        /// 目标应用 ID。
        app_id: String,
        /// 未读角标原始文案（如 `"5"` / `"•"`；`None` 表示清除角标）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        badge_label: Option<String>,
        /// 解析出的数值未读计数（非数字或清除时为 `None`）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        count: Option<u32>,
    },
    /// 控制端 → 被控端：显式对齐键盘锁定键状态（建连就绪 / 窗口获焦时可选发送；`None` 表示保持被控端原状）。
    SetLockState {
        /// 目标 CapsLock 状态（`None` = 保持不变）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        caps_lock: Option<bool>,
        /// 目标 NumLock 状态（`None` = 保持不变）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        num_lock: Option<bool>,
        /// 目标 ScrollLock 状态（`None` = 保持不变）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scroll_lock: Option<bool>,
    },
    /// 被控端 → 控制端：只读上报被控端当前键盘锁定键状态快照（控制端仅更新本地缓存，绝不回发 `SetLockState`）。
    HostLockState {
        /// 被控端当前 CapsLock 状态。
        #[serde(default)]
        caps_lock: bool,
        /// 被控端当前 NumLock 状态。
        #[serde(default)]
        num_lock: bool,
        /// 被控端当前 ScrollLock 状态。
        #[serde(default)]
        scroll_lock: bool,
    },
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// 将原始字节切片编码为标准 RFC 4648 Base64 字符串（含 `=` 填充）。
pub fn base64_encode(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let out_len = input.len().div_ceil(3) * 4;
    let mut out = String::with_capacity(out_len);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(BASE64_ALPHABET[((triple >> 18) & 0x3F) as usize] as char);
        out.push(BASE64_ALPHABET[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(BASE64_ALPHABET[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(BASE64_ALPHABET[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn base64_decode_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// 将标准 RFC 4648 Base64 字符串解码为原始字节；长度、字符或填充非法时返回 `None`。
pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let num_groups = bytes.len() / 4;
    let mut out = Vec::with_capacity(num_groups * 3);
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == num_groups;
        let a = base64_decode_val(chunk[0])?;
        let b = base64_decode_val(chunk[1])?;
        match (chunk[2], chunk[3]) {
            (b'=', b'=') => {
                if !is_last || (b & 0x0F) != 0 {
                    return None;
                }
                out.push((a << 2) | (b >> 4));
            }
            (c_ch, b'=') => {
                if !is_last {
                    return None;
                }
                let c = base64_decode_val(c_ch)?;
                if (c & 0x03) != 0 {
                    return None;
                }
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            }
            (c_ch, d_ch) => {
                let c = base64_decode_val(c_ch)?;
                let d = base64_decode_val(d_ch)?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}

mod advisory;
pub use advisory::*;
mod window_msgs;
pub use window_msgs::*;

/// 规范化随 `ClientMediaCaps` 携带的初始鼠标模式：
/// 仅放行非默认模式 `"remote"` / `"local"`，其余值（含默认 `"smart"`、空串或未知值）一律归一化为 `None`。
pub fn sanitize_initial_mouse_mode(raw: &str) -> Option<&'static str> {
    match raw.trim() {
        "remote" => Some("remote"),
        "local" => Some("local"),
        _ => None,
    }
}

/// 将 [`DisplayControlMsg`] 序列化为 JSON 字节；超限（`> MAX_DISPLAY_CTRL_BYTES`）或序列化失败返回 `None`。
pub fn encode_display_ctrl(msg: &DisplayControlMsg) -> Option<Vec<u8>> {
    let bytes = serde_json::to_vec(msg).ok()?;
    (bytes.len() <= MAX_DISPLAY_CTRL_BYTES).then_some(bytes)
}

/// 从 JSON 字节反序列化 [`DisplayControlMsg`]；空载荷、超限（`> MAX_DISPLAY_CTRL_BYTES`）或格式错误返回 `None`。
pub fn decode_display_ctrl(bytes: &[u8]) -> Option<DisplayControlMsg> {
    if bytes.is_empty() || bytes.len() > MAX_DISPLAY_CTRL_BYTES {
        return None;
    }
    serde_json::from_slice(bytes).ok()
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod window_tests;
