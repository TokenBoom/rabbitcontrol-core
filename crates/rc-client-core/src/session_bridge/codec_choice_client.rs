//! 控制端 `codec_choice_v1` 会话态状态机（协商回显、激活边界、意图合并、出画确认与诊断快照）。
//!
//! # 设计不变量
//! - **纯单线程零锁逻辑**：由 `session_bridge::session_loop` 单线程驱动，绝不引入锁竞争或阻塞；
//! - **绝不误报成功**：发送请求时不篡改 `host_actual_codec` 与 `client_rendered_codec`，
//!   必须先收 Host 权威 `Capabilities` 确认编码，再等本机解码上屏对应桌面 IDR
//!   `(conn_epoch, seq >= start_seq, actual_codec)` 方可进入 `Confirmed`；
//! - **严格有界时间预算**：排队等待激活（2s）、等待 Host 回执（8s）、等待首帧 IDR 确认（8s）
//!   均受单调时钟约束，永不无限转圈、永不重发风暴；
//! - **跨重连隔离**：`Reconnecting` / `Resumed` / `Rebuilt` 均重置作用域、清空旧失败与旧 IDR 缓存。

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use rc_encode::Codec;
use rc_pipeline::{
    CodecAccelerationEvidence, CodecCapability, CodecDecodeFailure, CodecDirection, CodecEvidence,
    CodecRestrictionReason, CodecSupportState, DecodedIdrEvent,
};
use serde::{Deserialize, Serialize};

use crate::codec_selector::{
    evaluate_manual_codec, CodecCircuitBreaker, ManualCodecContext, ManualCodecDecision,
};
use crate::display_ctrl::{
    sanitize_backend_label, ClientCodecChoiceExt, CodecChoiceExtField, CodecChoiceMode,
    CodecOpOutcome, DisplayControlMsg, HostCodecChoiceExt, StreamCodec,
    CODEC_CHOICE_PROTOCOL_VERSION,
};

/// 菜单固定展示顺序：AV1 / HEVC / H.264。
pub const CANONICAL_CODEC_ORDER: [Codec; 3] = [Codec::Av1, Codec::Hevc, Codec::H264];

/// 用户选择在等待 v1 激活期间的有界排队超时。
pub(super) const QUEUED_INTENT_TIMEOUT: Duration = Duration::from_secs(2);
/// 等待被控端 `Capabilities` 回执 `request_id` 的有界超时。
pub(super) const HOST_ACK_TIMEOUT: Duration = Duration::from_secs(8);
/// 等待本地解码上屏对应桌面 IDR 的有界超时。
pub(super) const FRAME_CONFIRM_TIMEOUT: Duration = Duration::from_secs(8);
/// 等待本地 IDR 确认期间触发一次主动 IDR 补请求的间隔（单次，零风暴）。
pub(super) const FRAME_CONFIRM_IDR_NUDGE: Duration = Duration::from_secs(2);
/// v1 运行期解码失败恢复保护窗口（与 `hud_health.rs` 对齐，防止 5s 误杀正在回退的会话）。
pub(super) const RECOVERY_HEALTH_BUDGET: Duration = Duration::from_secs(8);
/// 已解码桌面 IDR 近期缓存容量（覆盖 UDP 早到领先 Stream A 的常见乱序窗口）。
const RECENT_DECODED_IDR_CAP: usize = 16;

/// 进程级本地撤回开关：`RC_DISABLE_CODEC_CHOICE_V1=1` 时立即关闭 v1 协商并回退旧路径（T24）。
pub(crate) fn is_codec_choice_v1_locally_enabled() -> bool {
    !std::env::var("RC_DISABLE_CODEC_CHOICE_V1")
        .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
        .unwrap_or(false)
}

/// 控制端编解码切换生命周期状态（供 UI 区分「请求中 / 待出画 / 已确认 / 已回退 / 已拒绝 / 不可用」）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodecChoiceUiState {
    /// 稳态空闲。
    #[default]
    Idle,
    /// 已发出请求（或正在等待 v1 激活），等待被控端权威确认。
    PendingHost,
    /// 被控端已确认目标编码格式与起始帧序号，等待本机真实解码上屏确认 IDR。
    PendingFrame,
    /// 本机已真实解码并上屏确认当前目标格式。
    Confirmed,
    /// 目标格式初始化或运行失败，已自动恢复到其他可用格式。
    Fallback,
    /// 请求因硬约束、旧端不支持或非法参数被无副作用拒绝。
    Rejected,
    /// 目标与所有回退候选均失败，当前无可用视频流。
    Unavailable,
}

/// 单个固定菜单项（AV1 / HEVC / H.264）的跨端统一展示状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodecOptionStatus {
    /// 编解码格式。
    pub codec: StreamCodec,
    /// 当前是否允许用户手动发起一次真实尝试。
    pub selectable: bool,
    /// 自动模式是否将该格式视为已确认硬件推荐项。
    pub recommended: bool,
    /// 历史失败或未知态下是否允许显式重试。
    pub can_retry: bool,
    /// 被控端编码侧支持状态。
    pub host_support: CodecSupportState,
    /// 控制端解码侧支持状态。
    pub client_support: CodecSupportState,
    /// 被控端编码侧硬件加速证据。
    pub host_acceleration: CodecAccelerationEvidence,
    /// 控制端解码侧硬件加速证据。
    pub client_acceleration: CodecAccelerationEvidence,
    /// 有限受限或提示原因枚举。
    pub reason: CodecRestrictionReason,
}

/// 推给前端/UI 的完整视频编解码能力与切换状态快照（零原始报错、零路径、零热路径锁）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodecChoiceSnapshot {
    /// 当前连接是否已激活 `codec_choice_v1` 端到端协议。
    pub v1_active: bool,
    /// 本机后台硬件能力探测是否仍在进行中。
    pub probing: bool,
    /// 用户/系统期望的选择模式（自动或手动）。
    pub desired_mode: CodecChoiceMode,
    /// 当 `desired_mode == Manual` 时的目标编码格式。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desired_codec: Option<StreamCodec>,
    /// 被控端当前权威报告正在编码的格式。
    pub host_actual_codec: StreamCodec,
    /// 本机控制端当前已在屏幕上真实解码确认的格式（未确认首张对应 IDR 时为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_rendered_codec: Option<StreamCodec>,
    /// 被控端当前编码器的结构化硬件加速证据。
    pub host_acceleration: CodecAccelerationEvidence,
    /// 被控端当前编码器规范短标签。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_backend: Option<String>,
    /// 控制端当前解码器的结构化硬件加速证据。
    pub client_acceleration: CodecAccelerationEvidence,
    /// 控制端当前解码器规范短标签。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_backend: Option<String>,
    /// 当前切换流程状态。
    pub switch_state: CodecChoiceUiState,
    /// 最近一次受限/回退/拒绝原因。
    pub last_reason: CodecRestrictionReason,
    /// 固定三项（AV1 / HEVC / H.264）的菜单能力列表。
    pub options: Vec<CodecOptionStatus>,
}

/// `ClientCodecChoiceState` 产出的待执行动作（由 `session_loop` 统一发包、装许可与推 UI）。
#[derive(Debug, Default)]
pub(super) struct ClientCodecActions {
    /// 需要按顺序排入 `pending_display_tx` 的扩展控制消息 `(is_activate_boundary, msg)`。
    pub(super) outbound: Vec<(bool, DisplayControlMsg)>,
    /// v1 刚刚完成激活：调用方必须开启 `client.set_recoverable_decode_errors(true)` 并清理旧排队操作。
    pub(super) v1_just_activated: bool,
    /// 需要向 `ControllerPipeline` 安装的同格式重试许可 `(codec, start_seq)`。
    pub(super) install_retry_permit: Option<(Codec, u64)>,
    /// 需要向对端发送一次主动 IDR 补请求（等待确认超 2s 时最多发一次）。
    pub(super) request_idr: bool,
    /// 需回退旧协议执行的切换意图（仅当对端明确为旧端且非 v1 激活态时产生）。
    pub(super) legacy_fallback_choice: Option<(CodecChoiceMode, Option<StreamCodec>)>,
    /// 快照内容发生变化，需要推送 `SessionUpdate::CodecChoiceState`。
    pub(super) snapshot_dirty: bool,
    /// `desired_mode`/`desired_codec` 已由状态机回滚或权威同步，需要同步 `user_pinned_codec`。
    pub(super) sync_user_pin: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NegotiationPhase {
    /// 尚未收到合法 `HostCodecChoiceExt` 或已判定为旧端。
    Idle,
    /// 已回显 `scope` 与 `decode_evidence`（`activate=false`），等待 Host 返回 `ready=true`。
    EchoSent,
    /// 已发送 `activate=true` 严格 FIFO 边界，全面接管本连接桌面编解码选择。
    Activated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InflightCodecRequest {
    request_id: u64,
    mode: CodecChoiceMode,
    codec: Option<Codec>,
    sent_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingFrameConfirm {
    conn_epoch: u64,
    codec: Codec,
    start_seq: Option<u64>,
    is_fallback: bool,
    started_at: Instant,
    idr_nudged: bool,
}

/// 控制端 `codec_choice_v1` 全生命周期状态机。
pub(in crate::session_bridge) struct ClientCodecChoiceState {
    enabled: bool,
    phase: NegotiationPhase,
    peer_legacy_confirmed: bool,
    peer_ever_v1: bool,
    scope: u64,
    conn_epoch: u64,
    decode_caps_rev: u64,
    last_host_state_rev: u64,
    next_request_id: u64,

    desired_mode: CodecChoiceMode,
    desired_codec: Option<Codec>,
    host_active_mode: CodecChoiceMode,
    host_manual_codec: Option<Codec>,
    host_actual_codec: Codec,
    host_start_seq: Option<u64>,
    host_active_stream_req_id: Option<u64>,
    host_acceleration: CodecAccelerationEvidence,
    host_backend: Option<String>,
    host_encode_evidence: Vec<CodecEvidence>,

    client_decode_evidence: Vec<CodecEvidence>,
    pending_local_decode_evidence: Option<Vec<CodecEvidence>>,
    client_rendered_codec: Option<Codec>,
    client_acceleration: CodecAccelerationEvidence,
    client_backend: Option<String>,

    switch_state: CodecChoiceUiState,
    last_reason: CodecRestrictionReason,
    last_processed_op: Option<(u64, CodecOpOutcome, Codec)>,
    inflight_request: Option<InflightCodecRequest>,
    queued_intent: Option<(CodecChoiceMode, Option<Codec>, Instant)>,
    pending_frame: Option<PendingFrameConfirm>,
    recent_decoded_idrs: VecDeque<DecodedIdrEvent>,
    last_reported_failure: Option<(u64, Codec, u64)>,
    recovery_in_flight_until: Option<Instant>,
}

impl ClientCodecChoiceState {
    pub(super) fn new(
        enabled: bool,
        conn_epoch: u64,
        initial_decode_evidence: Vec<CodecEvidence>,
        client_backend: Option<String>,
        client_acceleration: CodecAccelerationEvidence,
    ) -> Self {
        Self {
            enabled,
            phase: NegotiationPhase::Idle,
            peer_legacy_confirmed: false,
            peer_ever_v1: false,
            scope: 0,
            conn_epoch,
            decode_caps_rev: 1,
            last_host_state_rev: 0,
            next_request_id: 1,
            desired_mode: CodecChoiceMode::Auto,
            desired_codec: None,
            host_active_mode: CodecChoiceMode::Auto,
            host_manual_codec: None,
            host_actual_codec: Codec::H264,
            host_start_seq: None,
            host_active_stream_req_id: None,
            host_acceleration: CodecAccelerationEvidence::Unverified,
            host_backend: None,
            host_encode_evidence: Vec::new(),
            client_decode_evidence: initial_decode_evidence,
            pending_local_decode_evidence: None,
            client_rendered_codec: None,
            client_acceleration,
            client_backend: client_backend.as_deref().and_then(sanitize_backend_label),
            switch_state: CodecChoiceUiState::Idle,
            last_reason: CodecRestrictionReason::None,
            last_processed_op: None,
            inflight_request: None,
            queued_intent: None,
            pending_frame: None,
            recent_decoded_idrs: VecDeque::with_capacity(RECENT_DECODED_IDR_CAP),
            last_reported_failure: None,
            recovery_in_flight_until: None,
        }
    }

    pub(in crate::session_bridge) const fn is_v1_active(&self) -> bool {
        self.enabled && matches!(self.phase, NegotiationPhase::Activated)
    }

    pub(super) const fn is_negotiating_v1(&self) -> bool {
        self.enabled && matches!(self.phase, NegotiationPhase::EchoSent)
    }

    pub(super) const fn is_peer_legacy_confirmed(&self) -> bool {
        self.peer_legacy_confirmed
    }

    pub(super) const fn peer_ever_v1(&self) -> bool {
        self.peer_ever_v1
    }

    pub(super) const fn is_manual_locked(&self) -> bool {
        matches!(self.desired_mode, CodecChoiceMode::Manual) && self.desired_codec.is_some()
    }

    pub(super) fn desired_manual_codec(&self) -> Option<StreamCodec> {
        if matches!(self.desired_mode, CodecChoiceMode::Manual) {
            self.desired_codec.map(StreamCodec::from)
        } else {
            None
        }
    }

    pub(super) const fn scope(&self) -> u64 {
        self.scope
    }

    pub(super) const fn switch_state(&self) -> CodecChoiceUiState {
        self.switch_state
    }

    /// 供 `hud_health.rs` 查询：当前是否正处于有界 8s 内的 v1 编解码切换/失败恢复窗口。
    pub(super) fn is_recovery_in_flight(&self, now: Instant) -> bool {
        if self
            .recovery_in_flight_until
            .is_some_and(|until| now < until)
        {
            return true;
        }
        if let Some(req) = self.inflight_request {
            if now.saturating_duration_since(req.sent_at) < HOST_ACK_TIMEOUT {
                return true;
            }
        }
        if let Some(pf) = self.pending_frame {
            if now.saturating_duration_since(pf.started_at) < FRAME_CONFIRM_TIMEOUT {
                return true;
            }
        }
        false
    }

    /// 构造用于 `ClientMediaCaps.codec_choice_v1` 的当前扩展字段（若尚未获得合法 `scope` 则返回 `Absent`）。
    pub(in crate::session_bridge) fn current_client_ext(
        &self,
        activate: bool,
    ) -> CodecChoiceExtField<ClientCodecChoiceExt> {
        if !self.enabled || self.scope == 0 {
            return CodecChoiceExtField::Absent;
        }
        CodecChoiceExtField::valid(ClientCodecChoiceExt {
            version: CODEC_CHOICE_PROTOCOL_VERSION,
            scope: self.scope,
            decode_caps_rev: self.decode_caps_rev.max(1),
            activate,
            decode_evidence: self.client_decode_evidence.clone(),
        })
    }

    /// 更新本机解码器后端标签与诚实硬件加速证据（仅冷路径调用：构造、热升级或解码器热切后）。
    pub(super) fn update_client_decoder_info(
        &mut self,
        backend: Option<&str>,
        acceleration: CodecAccelerationEvidence,
    ) -> bool {
        let next_backend = backend.and_then(sanitize_backend_label);
        if self.client_backend == next_backend && self.client_acceleration == acceleration {
            return false;
        }
        self.client_backend = next_backend;
        self.client_acceleration = acceleration;
        true
    }

    /// 更新本机解码能力依据（后台探测完成或 `tools_only` 热升级后调用）；若有变更则递增 `decode_caps_rev`。
    pub(in crate::session_bridge) fn update_client_decode_evidence(
        &mut self,
        evidence: Vec<CodecEvidence>,
    ) -> bool {
        self.pending_local_decode_evidence = None;
        if self.client_decode_evidence == evidence {
            return false;
        }
        self.client_decode_evidence = evidence;
        self.decode_caps_rev = self.decode_caps_rev.saturating_add(1).max(1);
        true
    }

    /// 媒体暂停态下暂存最新本机解码依据供 UI 展示，不提前递增 `decode_caps_rev` 避免与 Host 失步。
    pub(in crate::session_bridge) fn set_pending_local_decode_evidence(
        &mut self,
        evidence: Vec<CodecEvidence>,
    ) {
        if self.client_decode_evidence == evidence {
            self.pending_local_decode_evidence = None;
        } else {
            self.pending_local_decode_evidence = Some(evidence);
        }
    }

    pub(super) const fn has_pending_local_decode_evidence(&self) -> bool {
        self.pending_local_decode_evidence.is_some()
    }

    /// 进入 `Reconnecting` 或 `Resumed` / `Rebuilt` 后复位连接级协商作用域、在途请求与旧 IDR 缓存。
    pub(super) fn on_connection_reset(&mut self, new_conn_epoch: u64, reset_user_intent: bool) {
        self.phase = NegotiationPhase::Idle;
        self.peer_legacy_confirmed = false;
        self.scope = 0;
        self.conn_epoch = new_conn_epoch;
        self.last_host_state_rev = 0;
        self.host_start_seq = None;
        self.host_active_stream_req_id = None;
        self.host_encode_evidence.clear();
        self.pending_local_decode_evidence = None;
        self.client_rendered_codec = None;
        self.last_processed_op = None;
        self.inflight_request = None;
        self.pending_frame = None;
        self.recent_decoded_idrs.clear();
        self.last_reported_failure = None;
        self.recovery_in_flight_until = None;
        self.switch_state = CodecChoiceUiState::Idle;
        self.last_reason = CodecRestrictionReason::None;
        if reset_user_intent {
            self.peer_ever_v1 = false;
            self.desired_mode = CodecChoiceMode::Auto;
            self.desired_codec = None;
            self.host_active_mode = CodecChoiceMode::Auto;
            self.host_manual_codec = None;
            self.queued_intent = None;
            self.host_actual_codec = Codec::H264;
            self.host_acceleration = CodecAccelerationEvidence::Unverified;
            self.host_backend = None;
        }
    }

    /// 用户发起编码选择请求（自动或手动指定格式）。
    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_user_choice(
        &mut self,
        mode: CodecChoiceMode,
        codec: Option<StreamCodec>,
        now: Instant,
        host_supports_hevc: bool,
        host_supports_ext_codec_flags: bool,
        host_legacy_supported: &[String],
        client_legacy_decode_caps: &[CodecCapability],
        physical_width: u32,
        physical_height: u32,
        breaker: &CodecCircuitBreaker,
    ) -> ClientCodecActions {
        let mut actions = ClientCodecActions::default();
        let target_codec = match mode {
            CodecChoiceMode::Auto => None,
            CodecChoiceMode::Manual => codec.map(Codec::from),
        };
        if mode == CodecChoiceMode::Manual && target_codec.is_none() {
            self.switch_state = CodecChoiceUiState::Rejected;
            self.last_reason = CodecRestrictionReason::InvalidRequest;
            actions.snapshot_dirty = true;
            return actions;
        }

        // 若目标格式在手动模式下已被硬性约束禁止（无实现/禁用硬件/缺扩展协议/超已确认硬件上限），
        // 直接返回结构化拒绝状态，绝不静默丢弃也不破坏现有正常流。
        if let Some(c) = target_codec {
            let decision = self.evaluate_option_decision(
                c,
                host_supports_hevc,
                host_supports_ext_codec_flags,
                host_legacy_supported,
                client_legacy_decode_caps,
                physical_width,
                physical_height,
                breaker,
            );
            if !decision.allowed {
                self.switch_state = CodecChoiceUiState::Rejected;
                self.last_reason = decision.reason;
                actions.snapshot_dirty = true;
                return actions;
            }
        }

        // 明确判定为旧端（或本地已关闭 v1 开关）：直接走旧协议路径。
        if !self.enabled || self.peer_legacy_confirmed {
            self.desired_mode = mode;
            self.desired_codec = target_codec;
            self.pending_frame = None;
            self.switch_state = CodecChoiceUiState::PendingHost;
            self.last_reason = CodecRestrictionReason::None;
            actions.legacy_fallback_choice = Some((mode, codec));
            actions.snapshot_dirty = true;
            return actions;
        }

        // 尚在等待 v1 激活或已有在途请求等待 Host 回执：仅保留最新一条意图（防连点风暴），并清掉旧 pending_frame。
        if !self.is_v1_active() || self.inflight_request.is_some() {
            self.desired_mode = mode;
            self.desired_codec = target_codec;
            self.pending_frame = None;
            self.queued_intent = Some((mode, target_codec, now));
            self.switch_state = CodecChoiceUiState::PendingHost;
            self.last_reason = CodecRestrictionReason::None;
            actions.snapshot_dirty = true;
            return actions;
        }

        self.dispatch_v1_request(mode, target_codec, now, &mut actions);
        actions
    }

    fn dispatch_v1_request(
        &mut self,
        mode: CodecChoiceMode,
        codec: Option<Codec>,
        now: Instant,
        actions: &mut ClientCodecActions,
    ) {
        let request_id = self.next_request_id;
        self.next_request_id = self.next_request_id.saturating_add(1).max(1);
        self.desired_mode = mode;
        self.desired_codec = codec;
        self.pending_frame = None;
        self.inflight_request = Some(InflightCodecRequest {
            request_id,
            mode,
            codec,
            sent_at: now,
        });
        self.switch_state = CodecChoiceUiState::PendingHost;
        self.last_reason = CodecRestrictionReason::None;
        actions.outbound.push((
            false,
            DisplayControlMsg::CodecChoice {
                scope: self.scope,
                request_id,
                decode_caps_rev: self.decode_caps_rev.max(1),
                mode,
                codec,
            },
        ));
        actions.snapshot_dirty = true;
    }

    /// 处理入站 `Capabilities` 中的 `codec_choice_v1` 三态字段与旧版兼容字段。
    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_host_capabilities(
        &mut self,
        ext_field: &CodecChoiceExtField<HostCodecChoiceExt>,
        reported_codec: Option<StreamCodec>,
        encoder_hardware: Option<bool>,
        now: Instant,
        decode_caps: &[CodecCapability],
        refinement_caps: &rc_pipeline::RefinementCapability,
        legacy_pref: crate::codec_selector::CodecSelectionPref,
    ) -> ClientCodecActions {
        let mut actions = ClientCodecActions::default();
        if !self.enabled {
            self.apply_legacy_capabilities(reported_codec, encoder_hardware, now, &mut actions);
            return actions;
        }

        match ext_field {
            CodecChoiceExtField::Absent => {
                if self.is_v1_active() {
                    // v1 已激活后忽略无扩展旧帧，绝不退回旧逻辑。
                    return actions;
                }
                self.peer_legacy_confirmed = true;
                self.apply_legacy_capabilities(reported_codec, encoder_hardware, now, &mut actions);
                if let Some((mode, codec, _)) = self.queued_intent.take() {
                    actions.legacy_fallback_choice = Some((mode, codec.map(StreamCodec::from)));
                }
                actions
            }
            CodecChoiceExtField::Invalid => {
                // 坏扩展与 Absent 严格区分：绝不退回旧逻辑，保留当前状态。
                actions
            }
            CodecChoiceExtField::Valid(host_ext) => {
                self.handle_valid_host_ext(
                    host_ext,
                    now,
                    decode_caps,
                    refinement_caps,
                    legacy_pref,
                    &mut actions,
                );
                actions
            }
        }
    }

    fn apply_legacy_capabilities(
        &mut self,
        reported_codec: Option<StreamCodec>,
        encoder_hardware: Option<bool>,
        now: Instant,
        actions: &mut ClientCodecActions,
    ) {
        if let Some(sc) = reported_codec {
            let next_codec = Codec::from(sc);
            if self.host_actual_codec != next_codec {
                self.host_actual_codec = next_codec;
                actions.snapshot_dirty = true;
            }
            if matches!(self.switch_state, CodecChoiceUiState::PendingHost) {
                self.switch_state = CodecChoiceUiState::PendingFrame;
                self.pending_frame = Some(PendingFrameConfirm {
                    conn_epoch: self.conn_epoch,
                    codec: next_codec,
                    start_seq: None,
                    is_fallback: false,
                    started_at: now,
                    idr_nudged: false,
                });
                actions.snapshot_dirty = true;
            }
        }
        let next_accel = match encoder_hardware {
            Some(true) => CodecAccelerationEvidence::DeclaredHardware,
            Some(false) => CodecAccelerationEvidence::Software,
            None => CodecAccelerationEvidence::Unverified,
        };
        if self.host_acceleration != next_accel {
            self.host_acceleration = next_accel;
            actions.snapshot_dirty = true;
        }
    }

    fn handle_valid_host_ext(
        &mut self,
        host_ext: &HostCodecChoiceExt,
        now: Instant,
        decode_caps: &[CodecCapability],
        refinement_caps: &rc_pipeline::RefinementCapability,
        legacy_pref: crate::codec_selector::CodecSelectionPref,
        actions: &mut ClientCodecActions,
    ) {
        if host_ext.version != CODEC_CHOICE_PROTOCOL_VERSION || host_ext.scope == 0 {
            return;
        }
        self.peer_ever_v1 = true;
        if host_ext.scope != self.scope {
            self.scope = host_ext.scope;
            self.peer_legacy_confirmed = false;
            self.phase = NegotiationPhase::EchoSent;
            self.last_host_state_rev = 0;
            self.last_processed_op = None;
            self.inflight_request = None;
            self.pending_frame = None;
            self.last_reported_failure = None;
            if let Some(pending_ev) = self.pending_local_decode_evidence.take() {
                if self.client_decode_evidence != pending_ev {
                    self.client_decode_evidence = pending_ev;
                    self.decode_caps_rev = self.decode_caps_rev.saturating_add(1).max(1);
                }
            }
            self.decode_caps_rev = self.decode_caps_rev.max(1);
            let echo_msg = super::display_ctrl::build_client_media_caps_msg_with_v1(
                decode_caps,
                refinement_caps,
                legacy_pref,
                self.current_client_ext(false),
            );
            actions.outbound.push((false, echo_msg));
            actions.snapshot_dirty = true;
        }
        if host_ext.state_rev < self.last_host_state_rev {
            return;
        }
        let state_rev_advanced = host_ext.state_rev > self.last_host_state_rev;
        self.last_host_state_rev = host_ext.state_rev;

        let prev_start_seq = self.host_start_seq;
        let prev_stream_req = self.host_active_stream_req_id;
        let prev_actual = self.host_actual_codec;

        self.host_active_mode = host_ext.active_mode;
        self.host_manual_codec = match host_ext.active_mode {
            CodecChoiceMode::Auto => None,
            CodecChoiceMode::Manual => Some(host_ext.active_codec),
        };
        self.host_actual_codec = host_ext.active_codec;
        self.host_start_seq = host_ext.start_seq;
        self.host_active_stream_req_id = host_ext.active_stream_req_id;
        self.host_acceleration = host_ext.active_acceleration;
        self.host_backend = host_ext
            .active_backend
            .as_deref()
            .and_then(sanitize_backend_label);
        self.host_encode_evidence = host_ext.encode_evidence.clone();
        actions.snapshot_dirty = true;

        if matches!(self.phase, NegotiationPhase::EchoSent)
            && host_ext.ready
            && host_ext.acked_decode_rev >= self.decode_caps_rev
        {
            self.phase = NegotiationPhase::Activated;
            actions.v1_just_activated = true;
            let activate_msg = super::display_ctrl::build_client_media_caps_msg_with_v1(
                decode_caps,
                refinement_caps,
                legacy_pref,
                self.current_client_ext(true),
            );
            actions.outbound.push((true, activate_msg));
        }

        let stream_changed = host_ext.start_seq != prev_start_seq
            || host_ext.active_stream_req_id != prev_stream_req
            || host_ext.active_codec != prev_actual;
        let will_dispatch_queued_now = self.is_v1_active() && self.queued_intent.is_some();
        let mut handled_op = false;

        if let Some(op) = host_ext.last_op.as_ref() {
            let op_key = (op.request_id, op.outcome, op.actual_codec);
            let matched_inflight = self
                .inflight_request
                .is_some_and(|req| req.request_id == op.request_id);
            let is_runtime_recovery = state_rev_advanced
                && matches!(
                    op.outcome,
                    CodecOpOutcome::Fallback | CodecOpOutcome::Unavailable
                )
                && (op.request_id == 0
                    || Some(op.request_id) == host_ext.active_stream_req_id
                    || Some(op.request_id) == prev_stream_req)
                && (stream_changed || op.outcome == CodecOpOutcome::Unavailable)
                && self.last_processed_op != Some(op_key);

            if matched_inflight || is_runtime_recovery {
                handled_op = true;
                actions.sync_user_pin = true;
                self.last_processed_op = Some(op_key);
                if matched_inflight {
                    self.inflight_request = None;
                }
                let already_failed_this_stream = host_ext.start_seq.is_some_and(|s| {
                    self.last_reported_failure.is_some_and(|(sc, fc, fseq)| {
                        sc == self.scope && fc == op.actual_codec && fseq >= s
                    })
                });
                let healthy_same_running = host_ext.start_seq == prev_start_seq
                    && self.client_rendered_codec == Some(op.actual_codec);

                match op.outcome {
                    CodecOpOutcome::Applied | CodecOpOutcome::Fallback => {
                        let is_fb = op.outcome == CodecOpOutcome::Fallback;
                        self.desired_mode = host_ext.active_mode;
                        self.desired_codec = self.host_manual_codec;
                        self.last_reason = op.reason;
                        if is_fb {
                            self.recovery_in_flight_until = Some(now + RECOVERY_HEALTH_BUDGET);
                        }
                        if already_failed_this_stream {
                            self.pending_frame = None;
                            self.switch_state = CodecChoiceUiState::PendingHost;
                        } else if !will_dispatch_queued_now {
                            if !healthy_same_running {
                                if let Some(s) = host_ext.start_seq {
                                    actions.install_retry_permit = Some((op.actual_codec, s));
                                }
                            }
                            self.arm_pending_frame_confirm(
                                op.actual_codec,
                                host_ext.start_seq,
                                is_fb,
                                now,
                            );
                        }
                    }
                    CodecOpOutcome::Rejected => {
                        self.desired_mode = host_ext.active_mode;
                        self.desired_codec = self.host_manual_codec;
                        self.switch_state = CodecChoiceUiState::Rejected;
                        self.last_reason = op.reason;
                    }
                    CodecOpOutcome::Unavailable => {
                        self.desired_mode = CodecChoiceMode::Auto;
                        self.desired_codec = None;
                        self.host_active_mode = CodecChoiceMode::Auto;
                        self.host_manual_codec = None;
                        self.pending_frame = None;
                        self.client_rendered_codec = None;
                        self.switch_state = CodecChoiceUiState::Unavailable;
                        self.last_reason = op.reason;
                        self.recovery_in_flight_until = None;
                    }
                }
            }
        }
        if !handled_op && stream_changed {
            if let Some(s) = host_ext.start_seq {
                if self.matches_recent_decoded_idr(host_ext.active_codec, Some(s)) {
                    self.client_rendered_codec = Some(host_ext.active_codec);
                }
            }
        }

        // 6) 若激活已完成且当前无在途请求，立即冲刷排队中的最新一条用户意图。
        if self.is_v1_active() && self.inflight_request.is_none() {
            if let Some((q_mode, q_codec, _)) = self.queued_intent.take() {
                self.dispatch_v1_request(q_mode, q_codec, now, actions);
            }
        }
    }

    fn arm_pending_frame_confirm(
        &mut self,
        codec: Codec,
        start_seq: Option<u64>,
        is_fallback: bool,
        now: Instant,
    ) {
        if self.matches_recent_decoded_idr(codec, start_seq) {
            self.client_rendered_codec = Some(codec);
            self.pending_frame = None;
            self.recovery_in_flight_until = None;
            self.switch_state = if is_fallback {
                CodecChoiceUiState::Fallback
            } else {
                CodecChoiceUiState::Confirmed
            };
            return;
        }
        self.switch_state = if is_fallback {
            CodecChoiceUiState::Fallback
        } else {
            CodecChoiceUiState::PendingFrame
        };
        self.pending_frame = Some(PendingFrameConfirm {
            conn_epoch: self.conn_epoch,
            codec,
            start_seq,
            is_fallback,
            started_at: now,
            idr_nudged: false,
        });
    }

    fn matches_recent_decoded_idr(&self, codec: Codec, start_seq: Option<u64>) -> bool {
        self.recent_decoded_idrs.iter().any(|ev| {
            ev.conn_epoch == self.conn_epoch
                && ev.codec == codec
                && start_seq.is_none_or(|s| ev.seq.0 >= s)
        })
    }

    /// 消费本机真实解码并上屏确认的桌面 IDR 事件：仅匹配 `(conn_epoch, codec, seq >= start_seq)` 时确认出画。
    pub(super) fn on_decoded_desktop_idrs(&mut self, events: &[DecodedIdrEvent]) -> bool {
        let mut dirty = false;
        for &ev in events {
            if ev.conn_epoch != self.conn_epoch {
                continue;
            }
            if self.recent_decoded_idrs.len() >= RECENT_DECODED_IDR_CAP {
                self.recent_decoded_idrs.pop_front();
            }
            self.recent_decoded_idrs.push_back(ev);

            if let Some(pf) = self.pending_frame {
                if pf.conn_epoch == ev.conn_epoch
                    && pf.codec == ev.codec
                    && pf.start_seq.is_none_or(|s| ev.seq.0 >= s)
                {
                    self.client_rendered_codec = Some(ev.codec);
                    self.pending_frame = None;
                    self.recovery_in_flight_until = None;
                    self.switch_state = if pf.is_fallback {
                        CodecChoiceUiState::Fallback
                    } else {
                        CodecChoiceUiState::Confirmed
                    };
                    dirty = true;
                }
            } else if ev.codec == self.host_actual_codec
                && self.host_start_seq.is_none_or(|s| ev.seq.0 >= s)
                && self.client_rendered_codec != Some(ev.codec)
            {
                self.client_rendered_codec = Some(ev.codec);
                dirty = true;
            }
        }
        dirty
    }

    /// 校验并将控制端管线产出的解码失败事件转化为精确归属的 `CodecChoiceFailure`（v1 模式下调用）。
    ///
    /// - 丢弃跨连接旧 `conn_epoch` 失败；
    /// - 丢弃早于当前 `host_start_seq` 的旧尝试回声；
    /// - 对相同 `(scope, codec, frame_seq)` 去重，零风暴。
    pub(super) fn on_pipeline_decode_failure(
        &mut self,
        failure: &CodecDecodeFailure,
        now: Instant,
    ) -> Option<DisplayControlMsg> {
        if !self.is_v1_active() || self.scope == 0 {
            return None;
        }
        if failure.conn_epoch != 0 && failure.conn_epoch != self.conn_epoch {
            return None;
        }
        let frame_seq = failure.frame_seq?.0;
        if let Some(start) = self.host_start_seq {
            if frame_seq < start {
                return None;
            }
        }
        let dedup_key = (self.scope, failure.codec, frame_seq);
        if self.last_reported_failure == Some(dedup_key) {
            return None;
        }
        self.last_reported_failure = Some(dedup_key);
        self.recovery_in_flight_until = Some(now + RECOVERY_HEALTH_BUDGET);
        // 若正在等待该失败格式的确认 IDR，则取消乐观等待并准备接收 Host 回退。
        if self
            .pending_frame
            .is_some_and(|pf| pf.codec == failure.codec)
        {
            self.pending_frame = None;
            self.switch_state = CodecChoiceUiState::PendingHost;
            self.last_reason = failure.restriction_reason;
        }
        Some(DisplayControlMsg::CodecChoiceFailure {
            scope: self.scope,
            stream_id: 0,
            frame_seq,
            codec: failure.codec,
            reason: failure.restriction_reason,
        })
    }

    /// 单调时钟拍驱动：执行排队等待激活（2s）、等待 Host 回执（8s）与等待出画确认（2s 补 IDR / 8s 超时）预算检查。
    pub(super) fn poll_timers(&mut self, now: Instant) -> ClientCodecActions {
        let mut actions = ClientCodecActions::default();

        if let Some((q_mode, q_codec, queued_at)) = self.queued_intent {
            if !self.is_v1_active()
                && now.saturating_duration_since(queued_at) >= QUEUED_INTENT_TIMEOUT
            {
                self.queued_intent = None;
                self.desired_mode = self.host_active_mode;
                self.desired_codec = self.host_manual_codec;
                self.switch_state = CodecChoiceUiState::Rejected;
                self.last_reason = if self.peer_legacy_confirmed {
                    CodecRestrictionReason::PeerLegacy
                } else {
                    CodecRestrictionReason::Busy
                };
                actions.snapshot_dirty = true;
                actions.sync_user_pin = true;
                let _ = (q_mode, q_codec);
            }
        }

        if let Some(req) = self.inflight_request {
            if now.saturating_duration_since(req.sent_at) >= HOST_ACK_TIMEOUT {
                self.inflight_request = None;
                self.desired_mode = self.host_active_mode;
                self.desired_codec = self.host_manual_codec;
                self.switch_state = CodecChoiceUiState::Rejected;
                self.last_reason = CodecRestrictionReason::Busy;
                actions.snapshot_dirty = true;
                actions.sync_user_pin = true;
                if self.is_v1_active() {
                    if let Some((q_mode, q_codec, _)) = self.queued_intent.take() {
                        self.dispatch_v1_request(q_mode, q_codec, now, &mut actions);
                    }
                }
            }
        }

        if let Some(ref mut pf) = self.pending_frame {
            let elapsed = now.saturating_duration_since(pf.started_at);
            if elapsed >= FRAME_CONFIRM_TIMEOUT {
                self.pending_frame = None;
                self.switch_state = CodecChoiceUiState::Fallback;
                self.last_reason = CodecRestrictionReason::DecodeFailed;
                actions.snapshot_dirty = true;
            } else if !pf.idr_nudged && elapsed >= FRAME_CONFIRM_IDR_NUDGE {
                pf.idr_nudged = true;
                actions.request_idr = true;
            }
        }

        actions
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_option_decision(
        &self,
        codec: Codec,
        host_supports_hevc: bool,
        host_supports_ext_codec_flags: bool,
        host_legacy_supported: &[String],
        client_legacy_decode_caps: &[CodecCapability],
        physical_width: u32,
        physical_height: u32,
        breaker: &CodecCircuitBreaker,
    ) -> ManualCodecDecision {
        let legacy_host_caps = synthesize_legacy_host_encode_caps(
            host_supports_hevc,
            host_supports_ext_codec_flags,
            host_legacy_supported,
        );
        let fallback_host_evidence = if self.host_encode_evidence.is_empty() {
            synthesize_fallback_host_encode_evidence(
                self.peer_legacy_confirmed,
                host_supports_hevc,
                host_supports_ext_codec_flags,
                host_legacy_supported,
            )
        } else {
            Vec::new()
        };
        let host_ev_slice = if self.host_encode_evidence.is_empty() {
            &fallback_host_evidence[..]
        } else {
            &self.host_encode_evidence[..]
        };

        let client_ev_slice = self
            .pending_local_decode_evidence
            .as_deref()
            .unwrap_or(&self.client_decode_evidence);
        let ctx = ManualCodecContext {
            host_encode_evidence: host_ev_slice,
            client_decode_evidence: client_ev_slice,
            host_legacy_encode_caps: &legacy_host_caps,
            client_legacy_decode_caps,
            supports_ext_codec_flags: host_supports_ext_codec_flags || self.is_v1_active(),
            peer_v1_active: self.is_v1_active() || !self.peer_legacy_confirmed,
            physical_width,
            physical_height,
            breaker,
        };
        evaluate_manual_codec(&ctx, codec)
    }

    /// 构造推送给前端与 `SessionHandle::codec_choice_snapshot()` 的最新完整诊断快照。
    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_snapshot(
        &self,
        probing: bool,
        host_supports_hevc: bool,
        host_supports_ext_codec_flags: bool,
        host_legacy_supported: &[String],
        client_legacy_decode_caps: &[CodecCapability],
        physical_width: u32,
        physical_height: u32,
        breaker: &CodecCircuitBreaker,
    ) -> CodecChoiceSnapshot {
        let mut options = Vec::with_capacity(CANONICAL_CODEC_ORDER.len());
        for codec in CANONICAL_CODEC_ORDER {
            let d = self.evaluate_option_decision(
                codec,
                host_supports_hevc,
                host_supports_ext_codec_flags,
                host_legacy_supported,
                client_legacy_decode_caps,
                physical_width,
                physical_height,
                breaker,
            );
            options.push(CodecOptionStatus {
                codec: StreamCodec::from(codec),
                selectable: d.allowed,
                recommended: d.recommended,
                can_retry: d.can_retry,
                host_support: d.encode_support,
                client_support: d.decode_support,
                host_acceleration: d.encode_acceleration,
                client_acceleration: d.decode_acceleration,
                reason: d.reason,
            });
        }

        CodecChoiceSnapshot {
            v1_active: self.is_v1_active(),
            probing,
            desired_mode: self.desired_mode,
            desired_codec: self.desired_codec.map(StreamCodec::from),
            host_actual_codec: StreamCodec::from(self.host_actual_codec),
            client_rendered_codec: self.client_rendered_codec.map(StreamCodec::from),
            host_acceleration: self.host_acceleration,
            host_backend: self.host_backend.clone(),
            client_acceleration: self.client_acceleration,
            client_backend: self.client_backend.clone(),
            switch_state: self.switch_state,
            last_reason: self.last_reason,
            options,
        }
    }
}

fn synthesize_legacy_host_encode_caps(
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

fn synthesize_fallback_host_encode_evidence(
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

#[cfg(test)]
#[path = "codec_choice_client_tests.rs"]
mod codec_choice_client_tests;
