use rc_types::{Error, Result};

/// 控制协议版本。Hello 携带，不匹配即拒收（本模块校验，T14 直接
/// 消费错误：`Error::Protocol` 本就是 `is_fatal() == true`）。
pub const PROTOCOL_VERSION: u8 = 1;

// ── 类型号（0x01..=0x12 全部实装）──

/// 线格式类型字节：`Hello`（client→host 握手请求）。
pub const TYPE_HELLO: u8 = 0x01;
/// 线格式类型字节：`Welcome`（host→client 握手裁定）。
pub const TYPE_WELCOME: u8 = 0x02;
/// 线格式类型字节：`IdrRequest`（client→host 请求关键帧）。
pub const TYPE_IDR_REQUEST: u8 = 0x03;
/// 线格式类型字节：`IdrAck`（host→client 关键帧已编出）。
pub const TYPE_IDR_ACK: u8 = 0x04;
/// 线格式类型字节：`ProbePing`（双向 RTT/偏移探测）。
pub const TYPE_PROBE_PING: u8 = 0x05;
/// 线格式类型字节：`ProbePong`（双向探测应答）。
pub const TYPE_PROBE_PONG: u8 = 0x06;
/// 线格式类型字节：`SetBitrate`（client→host 设定码率）。
pub const TYPE_SET_BITRATE: u8 = 0x07;
/// 线格式类型字节：`BwProbeRequest`（client→host 请求探测流）。
pub const TYPE_BW_PROBE_REQUEST: u8 = 0x08;
/// 线格式类型字节：`BwProbeData`（host→client 探测数据，走 datagram）。
pub const TYPE_BW_PROBE_DATA: u8 = 0x09;
/// 线格式类型字节：`InputAck`（host→client 输入注入回执）。
pub const TYPE_INPUT_ACK: u8 = 0x0A;
/// 线格式类型字节：`ReconnectRequest`（client→host 重连续传请求）。
pub const TYPE_RECONNECT_REQUEST: u8 = 0x0B;
/// 线格式类型字节：`Bye`（双向优雅关闭 / 饱和刷新）。
pub const TYPE_BYE: u8 = 0x0C;
/// 线格式类型字节：`AuthChallenge`（host→client 密码挑战，M2-5 / T19）。
pub const TYPE_AUTH_CHALLENGE: u8 = 0x0D;
/// 线格式类型字节：`AuthResponse`（client→host 挑战应答，M2-5 / T19）。
pub const TYPE_AUTH_RESPONSE: u8 = 0x0E;
/// 线格式类型字节：`ClipboardNotify`（双向，剪贴板文本通知，M2-8 / T20）。
pub const TYPE_CLIPBOARD_NOTIFY: u8 = 0x0F;
/// 线格式类型字节：`ToolChannel`（双向，工具复用通道：文件/终端/端口映射/音频控制）。
pub const TYPE_TOOL_CHANNEL: u8 = 0x10;
/// 线格式类型字节：`AudioFrame`（双向，音频帧传输通道）。
pub const TYPE_AUDIO_FRAME: u8 = 0x11;
/// 线格式类型字节：`OwnerAuthResponse`（client→host 自控免密挑战签名应答）。
pub const TYPE_OWNER_AUTH_RESPONSE: u8 = 0x12;
/// 线格式类型字节：`ControllerMeta`（client→host 上报控制端设备元数据与会话模式）。
pub const TYPE_CONTROLLER_META: u8 = 0x16;

/// 控制端元数据会话模式：`remote_control`（完全控制）。
pub const CONTROLLER_MODE_REMOTE_CONTROL: u8 = 0;
/// 控制端元数据会话模式：`watch_only`（仅观看）。
pub const CONTROLLER_MODE_WATCH_ONLY: u8 = 1;
/// 控制端元数据会话模式：`tools`（纯工具模式）。
pub const CONTROLLER_MODE_TOOLS: u8 = 2;

/// `ControllerMeta` 单个字符串字段（`device_id` / `device_name` / `os`）的最大 UTF-8 字节数。
pub const MAX_CONTROLLER_META_FIELD_BYTES: usize = 256;

/// 工具复用子通道号：文件传输（W2）。
pub const TOOL_CHANNEL_FILE: u8 = 1;
/// 工具复用子通道号：PTY 终端（W3）。
pub const TOOL_CHANNEL_TERMINAL: u8 = 2;
/// 工具复用子通道号：端口转发（W4）。
pub const TOOL_CHANNEL_PORTMAP: u8 = 3;
/// 工具复用子通道号：音频控制。
pub const TOOL_CHANNEL_AUDIO_CTRL: u8 = 4;
/// 工具复用子通道号：显示控制（分辨率与帧率热切换）。
pub const TOOL_CHANNEL_DISPLAY_CTRL: u8 = 5;

/// 工具复用单条载荷最大字节数（256 KiB）。
pub const MAX_TOOL_PAYLOAD_BYTES: usize = 256 * 1024;

/// 被控端工具复用通道的按操作类型权限位。
///
/// 仅门控用户级工具通道（[`TOOL_CHANNEL_FILE`]、[`TOOL_CHANNEL_TERMINAL`]、
/// [`TOOL_CHANNEL_PORTMAP`]）；[`TOOL_CHANNEL_AUDIO_CTRL`] 与
/// [`TOOL_CHANNEL_DISPLAY_CTRL`] 等内部控制通道始终放行。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolPermissions {
    /// 是否允许控制端使用 W2 文件传输通道（[`TOOL_CHANNEL_FILE`]）。
    pub allow_file_transfer: bool,
    /// 是否允许控制端使用 W3 远程终端通道（[`TOOL_CHANNEL_TERMINAL`]）。
    pub allow_terminal: bool,
    /// 是否允许控制端使用 W4 端口映射通道（[`TOOL_CHANNEL_PORTMAP`]）。
    pub allow_port_map: bool,
}

impl Default for ToolPermissions {
    fn default() -> Self {
        Self::all_allowed()
    }
}

impl ToolPermissions {
    /// 全部工具通道均允许（默认兼容值，亦用于同账号本人自控会话）。
    pub const fn all_allowed() -> Self {
        Self {
            allow_file_transfer: true,
            allow_terminal: true,
            allow_port_map: true,
        }
    }

    /// 判定指定工具复用子通道是否允许通过。
    ///
    /// - `TOOL_CHANNEL_FILE` → `self.allow_file_transfer`
    /// - `TOOL_CHANNEL_TERMINAL` → `self.allow_terminal`
    /// - `TOOL_CHANNEL_PORTMAP` → `self.allow_port_map`
    /// - `TOOL_CHANNEL_AUDIO_CTRL` / `TOOL_CHANNEL_DISPLAY_CTRL` 及其他控制通道 → 始终 `true`
    pub const fn allows_channel(self, channel: u8) -> bool {
        match channel {
            TOOL_CHANNEL_FILE => self.allow_file_transfer,
            TOOL_CHANNEL_TERMINAL => self.allow_terminal,
            TOOL_CHANNEL_PORTMAP => self.allow_port_map,
            _ => true,
        }
    }
}

/// 音频编解码标识：16 位有符号小端 PCM。
pub const AUDIO_CODEC_PCM16: u8 = 0;
/// 音频编解码标识：IMA-ADPCM。
pub const AUDIO_CODEC_IMA_ADPCM: u8 = 1;

/// 单帧音频数据最大字节数（32 KiB）。
pub const MAX_AUDIO_FRAME_BYTES: usize = 32 * 1024;

/// 音频采样率下界（Hz，8 kHz）。
pub const MIN_AUDIO_SAMPLE_RATE: u32 = 8_000;
/// 音频采样率上界（Hz，192 kHz）。
pub const MAX_AUDIO_SAMPLE_RATE: u32 = 192_000;

/// 剪贴板文本的最大**字节数**（不是字符数）。与变长段 u16 长度前缀同宽，
/// 线格式上限与引擎上限共用这一个常量（单一事实源）。
/// 要提升上限必须走 `PROTOCOL_VERSION` 版本协商，不得私自改 u32 前缀。
pub const MAX_CLIPBOARD_TEXT_BYTES: usize = u16::MAX as usize;

/// [`ControlMessage::BwProbeRequest`] 的 `total_bytes` 线格式上限
/// （设计师裁定 256KB）：恶意 client 不得借探测流量打满带宽。
pub const MAX_BW_PROBE_BYTES: u32 = 256 * 1024;

/// AuthChallenge 盐长度（字节）。固定长度，线格式无长度前缀。
pub const AUTH_SALT_LEN: usize = 16;
/// AuthResponse 证明长度（字节）= PBKDF2-HMAC-SHA256 输出长度。
pub const AUTH_PROOF_LEN: usize = 32;
/// AuthChallenge.iterations 的线格式上限。decode 拒收 0 与超限值
/// （对齐 BwProbeRequest.total_bytes 的防灌边界纪律：恶意 host
/// 不得借荒谬迭代数烧 client CPU）。
pub const MAX_AUTH_ITERATIONS: u32 = 1_000_000;
/// OwnerAuthResponse 签名载荷最大字节数（1..=128）。
pub const MAX_OWNER_SIGNATURE_LEN: usize = 128;
/// Hello.auth_payload 携带自控票据载荷的合理长度上限（4 KiB）。
pub const MAX_OWNER_TICKET_PAYLOAD_LEN: usize = 4096;

/// Hello 请求 / Welcome 裁定共用的流参数（client 请求值，host 夹紧后
/// 的真值）。**线格式不做语义校验**：0 或离谱值照收，夹紧归 T14。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionParams {
    /// 画面宽（像素）。
    pub width: u32,
    /// 画面高（像素）。
    pub height: u32,
    /// 帧率（fps）。
    pub fps: u32,
    /// 视频码率（bps）。
    pub bitrate_bps: u32,
}

/// Hello 的鉴权方式：0=无、1=密码（M2-5 / T19）、2=自控免密签名票据（OwnerTicket PoP）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AuthMethod {
    /// 无鉴权。
    None = 0,
    /// 密码鉴权（M2-5 / T19 实装）。
    Password = 1,
    /// 自控免密签名票据鉴权（OwnerTicket PoP）。
    OwnerTicket = 2,
}

impl AuthMethod {
    /// 从线上字节解析鉴权方式；仅接受 `0`（None）、`1`（Password）、`2`（OwnerTicket）。
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Password),
            2 => Some(Self::OwnerTicket),
            _ => None,
        }
    }
}

/// Welcome 的鉴权状态。2=拒绝并断开。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AuthStatus {
    /// 通过（或无需鉴权）。
    Ok = 0,
    /// 需要挑战应答（T19）。
    ChallengeRequired = 1,
    /// 拒绝并断开。
    Rejected = 2,
}

/// IdrRequest 的原因（M2-3）：0=解码器 NeedKeyframe、1=停滞看门狗、
/// 2=重连恢复。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum IdrReason {
    /// 解码器报告 NeedKeyframe。
    DecoderNeedKeyframe = 0,
    /// 停滞看门狗触发（T16）。
    WatchdogStall = 1,
    /// 重连恢复（T17）。
    ReconnectRecovery = 2,
}

/// SetBitrate 的原因（M2-10）：0=初始、1=探测、2=手动。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BitrateReason {
    /// 会话初始码率。
    Initial = 0,
    /// 带宽探测调整（T15）。
    Probe = 1,
    /// 用户手动设定。
    Manual = 2,
}

/// Bye 的原因：0=正常关闭、1=u32 时间戳饱和刷新（T17：host 钟逼近
/// 71.6 分钟守卫线时发 1，client 以 resume=false 全新重连）、
/// 2=桌面会话切换（LoginWindow ↔ Aqua）、3=被其他设备接管抢占。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ByeReason {
    /// 正常关闭。
    Normal = 0,
    /// 时钟饱和刷新（T17）。
    Refresh = 1,
    /// 对端正在切换桌面会话（macOS LoginWindow ↔ Aqua），控制端可自动短延迟重连。
    SessionSwitching = 2,
    /// 连接已被其他设备接管（收到时立即停机并禁用自动重连）。
    Preempted = 3,
}

/// Welcome 的 host 能力位（newtype：位的语义只在访问器里展开）。
/// 未知 bit **拒收**（版本升级走 version 协商，不靠容忍未知位）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostFlags(pub u8);

impl HostFlags {
    /// bit0：ReconnectRequest.resume 被接受。
    pub const RESUME_ACCEPTED: u8 = 0b0000_0001;
    /// bit1：时钟纪元已重置（饱和刷新后新会话）。
    pub const CLOCK_EPOCH_RESET: u8 = 0b0000_0010;
    /// bit2：被控端支持像素级连续滚轮（`rc_input::InputEvent::MouseWheelPixel`）。
    pub const SUPPORTS_PIXEL_SCROLL: u8 = 0b0000_0100;
    /// bit3：被控端支持接收控制端元数据 `ControllerMeta`（`0x16`）。
    pub const SUPPORTS_CONTROLLER_META: u8 = 0b0000_1000;
    /// bit4：被控端当前已有活跃控制端且未声明接管，拒绝本次握手（`HostBusyControlled`）。
    pub const BUSY_CONTROLLED: u8 = 0b0001_0000;
    /// 已定义位的掩码；decode 用它拒绝未知 bit。
    pub const KNOWN_MASK: u8 = Self::RESUME_ACCEPTED
        | Self::CLOCK_EPOCH_RESET
        | Self::SUPPORTS_PIXEL_SCROLL
        | Self::SUPPORTS_CONTROLLER_META
        | Self::BUSY_CONTROLLED;
    /// [`Self::KNOWN_MASK`] 别名。
    pub const KNOWN_BITS: u8 = Self::KNOWN_MASK;

    /// bit0 是否置位（ReconnectRequest.resume 被接受）。
    pub const fn resume_accepted(&self) -> bool {
        self.0 & Self::RESUME_ACCEPTED != 0
    }

    /// bit1 是否置位（时钟纪元已重置）。
    pub const fn clock_epoch_reset(&self) -> bool {
        self.0 & Self::CLOCK_EPOCH_RESET != 0
    }

    /// bit2 是否置位（被控端支持像素级连续滚轮）。
    pub const fn supports_pixel_scroll(&self) -> bool {
        self.0 & Self::SUPPORTS_PIXEL_SCROLL != 0
    }

    /// bit3 是否置位（被控端支持接收控制端元数据 `ControllerMeta`）。
    pub const fn supports_controller_meta(&self) -> bool {
        self.0 & Self::SUPPORTS_CONTROLLER_META != 0
    }

    /// bit4 是否置位（被控端当前已有活跃控制端，拒绝非接管握手）。
    pub const fn busy_controlled(&self) -> bool {
        self.0 & Self::BUSY_CONTROLLED != 0
    }
}

/// 0x01 Hello（client→host）。version ≠ PROTOCOL_VERSION 在 decode 即
/// 拒收（本模块无状态机，拒收语义全部落在线格式层）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// 线上原样字段；decode 成功后恒等于 PROTOCOL_VERSION。
    pub version: u8,
    /// client 生成的会话标识（随机 u64，T14 负责生成策略）。
    pub session_id: u64,
    /// 请求参数（host 侧按显示器与编码器能力夹紧，见 Welcome）。
    pub requested: SessionParams,
    /// 鉴权方式（None / Password / OwnerTicket）。
    pub auth_method: AuthMethod,
    /// 鉴权载荷（线上带 auth_len u16 前缀；`OwnerTicket` 时携带序列化的 `owner_grant`，上限 [`MAX_OWNER_TICKET_PAYLOAD_LEN`]）。
    pub auth_payload: Vec<u8>,
}

/// 0x02 Welcome（host→client）：session_id 回显 + 裁定参数 + 状态位。
/// client 一律以 granted（裁定真值）为准。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Welcome {
    /// 回显 Hello 的会话标识。
    pub session_id: u64,
    /// host 裁定后的流参数（真值）。
    pub granted: SessionParams,
    /// 鉴权状态。
    pub auth_status: AuthStatus,
    /// host 能力位。
    pub host_flags: HostFlags,
}

/// 0x0D AuthChallenge（host→client，M2-5 / T19）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthChallenge {
    /// PBKDF2 盐：host 每次握手随机生成、一次性使用——重放旧 proof 必失败。
    pub salt: [u8; AUTH_SALT_LEN],
    /// PBKDF2 迭代次数（decode 校验 1..=MAX_AUTH_ITERATIONS）。
    pub iterations: u32,
}

/// 0x0E AuthResponse（client→host，M2-5 / T19）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthResponse {
    /// 证明 = PBKDF2-HMAC-SHA256(password_utf8, salt, iterations)。
    pub proof: [u8; AUTH_PROOF_LEN],
}

/// 一帧音频数据包（用于会话层发送与排空接口）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioFramePacket {
    /// 音频帧序号。
    pub seq: u32,
    /// 采集/播放时间戳（微秒）。
    pub timestamp_us: u32,
    /// 采样率（Hz，必须大于 0）。
    pub sample_rate: u32,
    /// 声道数（1=单声道，2=立体声）。
    pub channels: u8,
    /// 编解码标识（[`AUDIO_CODEC_PCM16`] 或 [`AUDIO_CODEC_IMA_ADPCM`]）。
    pub codec: u8,
    /// 音频帧数据，字节数 ≤ [`MAX_AUDIO_FRAME_BYTES`]。
    pub data: Vec<u8>,
}

/// 0x16 ControllerMeta（client→host）：控制端上报自身设备元数据与会话模式。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControllerMeta {
    /// 控制端设备 ID（如 9 位设备码，UTF-8 字节数 ≤ [`MAX_CONTROLLER_META_FIELD_BYTES`]）。
    pub device_id: String,
    /// 控制端设备名称（UTF-8 字节数 ≤ [`MAX_CONTROLLER_META_FIELD_BYTES`]）。
    pub device_name: String,
    /// 控制端操作系统标识（UTF-8 字节数 ≤ [`MAX_CONTROLLER_META_FIELD_BYTES`]）。
    pub os: String,
    /// 会话模式：`0 = remote_control`，`1 = watch_only`，`2 = tools`。
    pub mode: u8,
}

impl ControllerMeta {
    /// 将线上 `mode` 字节转换为标准模式字符串。
    pub const fn mode_str(&self) -> &'static str {
        match self.mode {
            CONTROLLER_MODE_REMOTE_CONTROL => "remote_control",
            CONTROLLER_MODE_WATCH_ONLY => "watch_only",
            CONTROLLER_MODE_TOOLS => "tools",
            _ => "remote_control",
        }
    }

    /// 校验控制端元数据各字段长度与模式枚举值是否合法。
    pub fn validate(&self) -> Result<()> {
        for (name, val) in [
            ("device_id", self.device_id.as_str()),
            ("device_name", self.device_name.as_str()),
            ("os", self.os.as_str()),
        ] {
            if val.len() > MAX_CONTROLLER_META_FIELD_BYTES {
                return Err(Error::InvalidConfig(format!(
                    "controller_meta.{name} {} bytes exceeds MAX_CONTROLLER_META_FIELD_BYTES {MAX_CONTROLLER_META_FIELD_BYTES}",
                    val.len()
                )));
            }
        }
        if self.mode > CONTROLLER_MODE_TOOLS {
            return Err(Error::InvalidConfig(format!(
                "controller_meta.mode must be 0..={CONTROLLER_MODE_TOOLS}, got {}",
                self.mode
            )));
        }
        Ok(())
    }
}

/// 一条控制消息。**通道约定**：除 [`ControlMessage::BwProbeData`] 走
/// datagram 通道外，其余全部走 rc-net reliable 流（rc-net 已按消息边界
/// 交付，decode 输入恰是一条完整消息的字节，不含传输层 u32 长度前缀）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlMessage {
    /// 0x01 Hello：client→host 握手请求（见 [`Hello`]）。
    Hello(Hello),
    /// 0x02 Welcome：host→client 握手裁定（见 [`Welcome`]）。
    Welcome(Welcome),
    /// 0x03 client→host。host 收到即 `HostPipeline::request_idr()`
    /// （T14 接线）。
    IdrRequest {
        /// 请求关键帧的原因。
        reason: IdrReason,
    },
    /// 0x04 host→client。frame_seq 对应 host 真编出的 IDR 帧
    /// （T16 去抖 / 复核用）。
    IdrAck {
        /// host 编出的 IDR 帧序号。
        frame_seq: u64,
    },
    /// 0x05 双向（T15）：RTT + 时钟偏移探测，默认 1s 间隔，兼保活。
    ProbePing {
        /// 探测序号（Pong 原样回显）。
        probe_id: u32,
        /// 发起方发送时刻（会话钟，微秒）。**u64 而非 rc-types 的
        /// u32 `Timestamp`**：后者 71.6 分钟饱和，线格式本身不能饱和
        /// （饱和守卫是 T17 会话层职责）。
        sender_clock_us: u64,
    },
    /// 0x06 双向（T15）：NTP 风格回显。发起方 RTT = now − t0，
    /// 偏移 = 中点差。
    ProbePong {
        /// 回显的探测序号。
        probe_id: u32,
        /// 原样回显的 Ping.sender_clock_us。
        echoed_clock_us: u64,
        /// 应答方应答时刻（会话钟，微秒，u64 同上）。
        responder_clock_us: u64,
    },
    /// 0x07 client→host（T15）：经 HostPipeline::set_bitrate 转发编码
    /// 线程。
    SetBitrate {
        /// 目标码率（bps）。
        bps: u32,
        /// 设定原因。
        reason: BitrateReason,
    },
    /// 0x08 client→host（T15 v0）：请求 host 发送 total_bytes 字节的
    /// 带宽探测流。total_bytes > MAX_BW_PROBE_BYTES 在 decode 即拒收。
    BwProbeRequest {
        /// 探测序号（Data 原样携带）。
        probe_id: u32,
        /// 请求的探测流总字节数（≤ 256KB）。
        total_bytes: u32,
    },
    /// 0x09 host→client，**走 datagram 通道**（不占 reliable 控制流）。
    /// padding 无长度前缀：消息为 `[type][probe_id u32][chunk_idx u32]`
    /// 加剩余字节（剩余即 padding，边界由承载它的数据报给出，消息内
    /// 不再自带上限）。注意：v0 测的是 pacer 天花板（50Mbps）而非真实
    /// 带宽，只是粗启发式，**禁止据此宣称「精确带宽」**（T15 / M3-3
    /// 边界）。
    BwProbeData {
        /// 回显的探测序号。
        probe_id: u32,
        /// 探测流分片序号。
        chunk_idx: u32,
        /// 不透明填充字节（线格式不解释其内容）。
        padding: Vec<u8>,
    },
    /// 0x0A host→client：key_batch_seq 按注入批计数（两侧 reliable
    /// 有序流独立计数天然对齐）；inject_done_us 为 host 会话钟，
    /// client 用偏移换算输入单程延迟（T15/T18）。
    InputAck {
        /// 被确认的输入批序号。
        key_batch_seq: u64,
        /// host 注入完成时刻（会话钟，微秒，u64 不饱和）。
        inject_done_us: u64,
    },
    /// 0x0B client→host（T17）：resume=1 请求保持管线续传；host 以
    /// Welcome.host_flags.bit0 应答是否接受。
    ReconnectRequest {
        /// 要恢复的会话标识（原 Hello 的 session_id）。
        session_id: u64,
        /// `true` = 请求保持管线续传（线上严格 0/1）。
        resume: bool,
    },
    /// 0x0C 双向：优雅关闭 / 饱和刷新。
    Bye {
        /// 关闭原因。
        reason: ByeReason,
    },
    /// 0x0D host→client：密码挑战（M2-5 / T19）。
    AuthChallenge(AuthChallenge),
    /// 0x0E client→host：挑战应答（M2-5 / T19）。
    AuthResponse(AuthResponse),
    /// 0x0F ClipboardNotify（双向，M2-8 / T20）。
    /// 线格式：`[0x0F][len u16 LE][text]`——text 是 UTF-8 原始字节，
    /// 可含 NUL，长度前缀定界、不做转义；len 按字节计（非字符数）。
    /// 空文本合法（len=0，语义：对端剪贴板无文本可粘）。
    /// 走 reliable 控制流（Stream A），绝不走 datagram / urgent。
    ClipboardNotify {
        /// UTF-8 文本，字节数 ≤ [`MAX_CLIPBOARD_TEXT_BYTES`]。
        text: String,
    },
    /// 0x10 ToolChannel（双向，工具复用通道）。
    /// 线格式：`[0x10][channel: u8][len: u32 LE][payload: len bytes]`。
    /// `channel` 必须为 `1..=5`，`len` ≤ [`MAX_TOOL_PAYLOAD_BYTES`]。
    /// 走 reliable 控制流（Stream A）。
    ToolChannel {
        /// 子通道号（[`TOOL_CHANNEL_FILE`]..=[`TOOL_CHANNEL_DISPLAY_CTRL`]）。
        channel: u8,
        /// 子通道载荷，字节数 ≤ [`MAX_TOOL_PAYLOAD_BYTES`]。
        payload: Vec<u8>,
    },
    /// 0x11 AudioFrame（双向，音频帧通道）。
    /// 线格式：`[0x11][seq: u32 LE][timestamp_us: u32 LE][sample_rate: u32 LE][channels: u8][codec: u8][len: u16 LE][data: len bytes]`。
    /// 走 reliable 控制流（Stream A）。
    AudioFrame {
        /// 音频帧序号。
        seq: u32,
        /// 采集/播放时间戳（微秒）。
        timestamp_us: u32,
        /// 采样率（Hz，必须大于 0）。
        sample_rate: u32,
        /// 声道数（1 或 2）。
        channels: u8,
        /// 编解码标识（[`AUDIO_CODEC_PCM16`] 或 [`AUDIO_CODEC_IMA_ADPCM`]）。
        codec: u8,
        /// 音频帧数据，字节数 ≤ [`MAX_AUDIO_FRAME_BYTES`]。
        data: Vec<u8>,
    },
    /// 0x12 OwnerAuthResponse（client→host，自控免密挑战签名应答）。
    /// 线格式：`[0x12][len: u16 LE (1..=128)][signature: len bytes]`。
    /// 走 reliable 控制流（Stream A）。
    OwnerAuthResponse {
        /// 对挑战 `(session_id, salt)` 的 PoP 签名（长度在 `1..=MAX_OWNER_SIGNATURE_LEN`）。
        signature: Vec<u8>,
    },
    /// 0x16 ControllerMeta（client→host，控制端设备元数据与连接模式）。
    /// 线格式：`[0x16][device_id_len: u16 LE][device_id][device_name_len: u16 LE][device_name][os_len: u16 LE][os][mode: u8]`。
    /// 走 reliable 控制流（Stream A）。
    ControllerMeta(ControllerMeta),
}
