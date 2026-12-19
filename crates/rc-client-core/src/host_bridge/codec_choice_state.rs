//! 被控端 `codec_choice_v1` 会话态状态机（协商作用域、幂等缓存、失败归属校验与窗口解耦）。
//!
//! 本模块纯逻辑、零锁、零阻塞，由 `host_bridge::session_loop` 单线程驱动：
//! - 严格区分 `manual_lock` 与自动画质偏好，防止刷新能力/切画质/高刷升级篡改手动锁；
//! - 严格分离 `active_stream_req_id` 与最近 `last_op`，防止被拒绝的新请求覆盖在途流归属；
//! - 维护有界 `recent_results`（上限 8 条）保证重复 `request_id` 幂等不重建；
//! - 为 `Unavailable` 终态提供有界 flush 窗口，确保终态快照发上 Stream A 后再退出。

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rc_encode::Codec;
use rc_pipeline::{
    CodecAccelerationEvidence, CodecCapability, CodecEvidence, CodecRestrictionReason,
};
use rc_session::HostSession;

use crate::display_ctrl::{
    sanitize_backend_label, ClientCodecChoiceExt, CodecChoiceExtField, CodecChoiceMode,
    CodecOpOutcome, CodecOpResult, HostCodecChoiceExt, CODEC_CHOICE_PROTOCOL_VERSION,
};

/// 最近操作结果幂等缓存容量上限。
const MAX_RECENT_OP_RESULTS: usize = 8;

/// 全部候选耗尽进入 `Unavailable` 后，等待终态 `Capabilities` 刷出 Stream A 的有界上限。
pub(super) const UNAVAILABLE_FLUSH_BUDGET: Duration = Duration::from_millis(400);

static NEXT_SCOPE_COUNTER: AtomicU64 = AtomicU64::new(1);

fn allocate_scope() -> u64 {
    let seq = NEXT_SCOPE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mixed = (seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)) ^ nanos.rotate_left(17);
    if mixed == 0 {
        seq.max(1)
    } else {
        mixed
    }
}

/// 进程级本地撤回开关：`RC_DISABLE_CODEC_CHOICE_V1=1` 时立即关闭 v1 协商并回退旧路径（T24）。
pub(super) fn is_codec_choice_v1_locally_enabled() -> bool {
    !std::env::var("RC_DISABLE_CODEC_CHOICE_V1")
        .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
        .unwrap_or(false)
}

/// 处理 `ClientMediaCaps.codec_choice_v1` 后上层需要执行的动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ClientExtAction {
    /// 旧端未携带扩展：继续走既有 `ClientMediaCaps` 路径。
    Legacy,
    /// 扩展非法/不匹配或版本未开启：若已激活 v1 则忽略旧字段，否则按旧端忽略坏扩展。
    Ignore,
    /// 已接收并保存控制端解码依据：只需回推带 `ready=true` 的 `Capabilities`（不重算旧自动升级）。
    SendAckOnly,
    /// 已收到匹配修订号的 `activate=true` 切换边界：切入 v1 仅发确认，不触发旧选型。
    Activated,
}

/// 对 `DisplayControlMsg::CodecChoice` 请求的前置校验结论。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum CodecChoiceRequestVerdict {
    /// 合法新请求：可进入候选裁决与重建。
    Accept,
    /// 相同 `request_id` 与相同参数的幂等重送：直接重发已知结果，绝不重建管线。
    Idempotent(CodecOpResult),
    /// 过期/错 scope/未激活/未来修订号/冲突重放：无副作用忽略，不替换 `last_op`。
    IgnoreNoSideEffect,
    /// 新请求本身语义非法（如 `Manual` 缺 `codec`）：无副作用拒绝（不拆管线、不清熔断）。
    Reject(CodecRestrictionReason),
}

/// 被控端 `codec_choice_v1` 全生命周期状态。
#[derive(Debug)]
pub(super) struct HostCodecChoiceState {
    enabled: bool,
    scope: u64,
    ready: bool,
    v1_activated: bool,
    acked_decode_rev: u64,
    state_rev: u64,
    host_encode_evidence: Vec<CodecEvidence>,
    client_decode_evidence: Vec<CodecEvidence>,
    active_mode: CodecChoiceMode,
    manual_lock: Option<Codec>,
    active_stream_req_id: Option<u64>,
    last_op: Option<CodecOpResult>,
    max_seen_request_id: u64,
    attempt_start_seq: Option<u64>,
    attempt_excluded: Vec<Codec>,
    recent_results: VecDeque<(u64, CodecChoiceMode, Option<Codec>, CodecOpResult)>,
    pending_unavailable_deadline: Option<Instant>,
}

impl HostCodecChoiceState {
    /// 构造新连接/接管周期的初始状态（生成全新非零 `scope`）。
    pub(super) fn new(
        enabled: bool,
        host_encode_evidence: Vec<CodecEvidence>,
        start_seq: Option<u64>,
    ) -> Self {
        Self {
            enabled,
            scope: allocate_scope(),
            ready: false,
            v1_activated: false,
            acked_decode_rev: 0,
            state_rev: 1,
            host_encode_evidence,
            client_decode_evidence: Vec::new(),
            active_mode: CodecChoiceMode::Auto,
            manual_lock: None,
            active_stream_req_id: None,
            last_op: None,
            max_seen_request_id: 0,
            attempt_start_seq: start_seq,
            attempt_excluded: Vec::new(),
            recent_results: VecDeque::with_capacity(MAX_RECENT_OP_RESULTS),
            pending_unavailable_deadline: None,
        }
    }

    /// 重连（`Resumed`）或 `Detached` 接管时重置连接级作用域与协商边界，同时保留或刷新起始序号。
    pub(super) fn reset_for_renegotiation(
        &mut self,
        host_encode_evidence: Vec<CodecEvidence>,
        start_seq: Option<u64>,
        keep_manual_lock: bool,
    ) {
        self.scope = allocate_scope();
        self.ready = false;
        self.v1_activated = false;
        self.acked_decode_rev = 0;
        self.state_rev = 1;
        self.host_encode_evidence = host_encode_evidence;
        self.client_decode_evidence.clear();
        if !keep_manual_lock {
            self.active_mode = CodecChoiceMode::Auto;
            self.manual_lock = None;
        }
        self.active_stream_req_id = None;
        self.last_op = None;
        self.max_seen_request_id = 0;
        self.attempt_start_seq = start_seq;
        self.attempt_excluded.clear();
        self.recent_results.clear();
        self.pending_unavailable_deadline = None;
    }

    pub(super) const fn is_v1_activated(&self) -> bool {
        self.enabled && self.v1_activated
    }

    pub(super) const fn is_v1_ready(&self) -> bool {
        self.enabled && self.ready
    }

    pub(super) const fn acked_decode_rev(&self) -> u64 {
        self.acked_decode_rev
    }

    #[cfg(test)]
    pub(super) const fn scope(&self) -> u64 {
        self.scope
    }

    pub(super) const fn manual_lock(&self) -> Option<Codec> {
        self.manual_lock
    }

    /// 硬件编码初始化失败退入软件兜底时解除已失效的手动格式锁定（允许后续探测刷新升回硬编）。
    pub(super) fn clear_manual_lock(&mut self) {
        self.active_mode = CodecChoiceMode::Auto;
        self.manual_lock = None;
    }

    pub(super) fn host_encode_evidence(&self) -> &[CodecEvidence] {
        &self.host_encode_evidence
    }

    pub(super) fn client_decode_evidence(&self) -> &[CodecEvidence] {
        &self.client_decode_evidence
    }

    pub(super) fn attempt_excluded(&self) -> &[Codec] {
        &self.attempt_excluded
    }

    pub(super) fn clear_attempt_excluded(&mut self) {
        self.attempt_excluded.clear();
    }

    pub(super) fn add_attempt_excluded(&mut self, codec: Codec) {
        if !self.attempt_excluded.contains(&codec) {
            self.attempt_excluded.push(codec);
        }
    }

    pub(super) fn update_host_encode_evidence(&mut self, evidence: Vec<CodecEvidence>) -> bool {
        if self.host_encode_evidence == evidence {
            return false;
        }
        self.host_encode_evidence = evidence;
        self.state_rev = self.state_rev.saturating_add(1);
        true
    }

    /// 处理入站 `ClientMediaCaps.codec_choice_v1` 三态扩展。
    pub(super) fn on_client_ext(
        &mut self,
        ext: &CodecChoiceExtField<ClientCodecChoiceExt>,
    ) -> ClientExtAction {
        if !self.enabled {
            return ClientExtAction::Legacy;
        }
        match ext {
            CodecChoiceExtField::Absent => {
                if self.v1_activated {
                    // 进入 v1 后收到无扩展的旧格式 ClientMediaCaps：忽略旧 codec 字段，不退回旧逻辑。
                    ClientExtAction::Ignore
                } else {
                    ClientExtAction::Legacy
                }
            }
            CodecChoiceExtField::Invalid => {
                // 坏扩展与 Absent 严格区分，绝不因坏扩展退回旧选型路径。
                ClientExtAction::Ignore
            }
            CodecChoiceExtField::Valid(c) => {
                if c.scope != self.scope || c.version != CODEC_CHOICE_PROTOCOL_VERSION {
                    return ClientExtAction::Ignore;
                }
                if c.decode_caps_rev < self.acked_decode_rev {
                    return ClientExtAction::Ignore;
                }
                if c.decode_caps_rev == self.acked_decode_rev
                    && self.ready
                    && !c.decode_evidence.is_empty()
                    && self.client_decode_evidence != c.decode_evidence
                {
                    // 同修订号冲突内容：不应用。
                    return ClientExtAction::Ignore;
                }
                let evidence_changed = c.decode_caps_rev > self.acked_decode_rev
                    || (!self.ready && !c.decode_evidence.is_empty());
                if evidence_changed {
                    self.acked_decode_rev = c.decode_caps_rev;
                    self.client_decode_evidence = c.decode_evidence.clone();
                    self.ready = true;
                    self.state_rev = self.state_rev.saturating_add(1);
                }
                if c.activate {
                    if !self.ready {
                        self.ready = true;
                        self.acked_decode_rev = c.decode_caps_rev;
                    }
                    if !self.v1_activated {
                        self.v1_activated = true;
                        self.state_rev = self.state_rev.saturating_add(1);
                    }
                    ClientExtAction::Activated
                } else {
                    ClientExtAction::SendAckOnly
                }
            }
        }
    }

    /// 前置校验 `DisplayControlMsg::CodecChoice`（scope / 激活态 / 修订号 / 幂等 / 防重放）。
    pub(super) fn validate_codec_choice_request(
        &self,
        scope: u64,
        request_id: u64,
        decode_caps_rev: u64,
        mode: CodecChoiceMode,
        codec: Option<Codec>,
    ) -> CodecChoiceRequestVerdict {
        if !self.is_v1_activated() || scope != self.scope || request_id == 0 {
            return CodecChoiceRequestVerdict::IgnoreNoSideEffect;
        }
        if decode_caps_rev == 0 || decode_caps_rev > self.acked_decode_rev {
            return CodecChoiceRequestVerdict::IgnoreNoSideEffect;
        }
        if let Some((_, prev_mode, prev_codec, cached)) = self
            .recent_results
            .iter()
            .find(|(id, _, _, _)| *id == request_id)
        {
            if *prev_mode == mode && *prev_codec == codec {
                return CodecChoiceRequestVerdict::Idempotent(cached.clone());
            }
            // 同号不同内容：无副作用忽略，绝不覆盖已有合法结果。
            return CodecChoiceRequestVerdict::IgnoreNoSideEffect;
        }
        if request_id < self.max_seen_request_id {
            return CodecChoiceRequestVerdict::IgnoreNoSideEffect;
        }
        if mode == CodecChoiceMode::Manual && codec.is_none() {
            return CodecChoiceRequestVerdict::Reject(CodecRestrictionReason::InvalidRequest);
        }
        if mode == CodecChoiceMode::Auto && codec.is_some() {
            return CodecChoiceRequestVerdict::Reject(CodecRestrictionReason::InvalidRequest);
        }
        CodecChoiceRequestVerdict::Accept
    }

    /// 校验控制端上报的 `CodecChoiceFailure` 是否真实归属于当前桌面尝试区间。
    pub(super) fn validate_failure_report(
        &self,
        scope: u64,
        stream_id: u16,
        frame_seq: u64,
        codec: Codec,
        host: &HostSession,
    ) -> bool {
        if !self.is_v1_activated()
            || scope != self.scope
            || stream_id != 0
            || !host.has_pipeline()
            || host.is_media_paused()
            || self.pending_unavailable_deadline.is_some()
        {
            return false;
        }
        if codec != host.active_codec() {
            return false;
        }
        if let Some(start) = self.attempt_start_seq {
            if frame_seq < start {
                return false;
            }
        }
        host.accepted_desktop_seq_contains(frame_seq)
    }

    /// 非 `CodecChoice` 触发的桌面重建完成后，同步更新尝试区间起始帧序号并递增 `state_rev`。
    pub(super) fn sync_attempt_start_seq(&mut self, start_seq: u64) {
        self.attempt_start_seq = Some(start_seq);
        self.state_rev = self.state_rev.saturating_add(1);
    }

    /// 记录一次 `CodecChoice` 操作结果，并同步更新 `manual_lock` / `active_stream_req_id` / `state_rev`。
    #[allow(clippy::too_many_arguments)]
    pub(super) fn commit_op_result(
        &mut self,
        request_id: u64,
        requested_mode: CodecChoiceMode,
        requested_codec: Option<Codec>,
        actual_codec: Codec,
        outcome: CodecOpOutcome,
        reason: CodecRestrictionReason,
        new_start_seq: Option<u64>,
    ) {
        if request_id > self.max_seen_request_id {
            self.max_seen_request_id = request_id;
        }
        match outcome {
            CodecOpOutcome::Applied => {
                self.active_mode = requested_mode;
                self.manual_lock = match requested_mode {
                    CodecChoiceMode::Auto => None,
                    CodecChoiceMode::Manual => Some(actual_codec),
                };
                self.active_stream_req_id = Some(request_id);
                if let Some(s) = new_start_seq {
                    self.attempt_start_seq = Some(s);
                }
                self.pending_unavailable_deadline = None;
            }
            CodecOpOutcome::Fallback => {
                // 回退到其他格式：若请求手动格式失败但恢复原手动锁定则保留原锁，否则解除失效锁定。
                if requested_mode == CodecChoiceMode::Auto || self.manual_lock != Some(actual_codec)
                {
                    self.active_mode = CodecChoiceMode::Auto;
                    self.manual_lock = None;
                }
                self.active_stream_req_id = Some(request_id);
                if let Some(s) = new_start_seq {
                    self.attempt_start_seq = Some(s);
                }
                self.pending_unavailable_deadline = None;
            }
            CodecOpOutcome::Rejected => {
                // 拒绝请求不改动 active_mode / manual_lock / active_stream_req_id。
            }
            CodecOpOutcome::Unavailable => {
                self.active_mode = CodecChoiceMode::Auto;
                self.manual_lock = None;
                self.active_stream_req_id = None;
                self.pending_unavailable_deadline = Some(Instant::now() + UNAVAILABLE_FLUSH_BUDGET);
            }
        }
        let result = CodecOpResult {
            request_id,
            requested_mode,
            requested_codec,
            actual_codec,
            outcome,
            reason,
        };
        if request_id > 0 {
            if self.recent_results.len() >= MAX_RECENT_OP_RESULTS {
                self.recent_results.pop_front();
            }
            self.recent_results.push_back((
                request_id,
                requested_mode,
                requested_codec,
                result.clone(),
            ));
        }
        self.last_op = Some(result);
        self.state_rev = self.state_rev.saturating_add(1);
    }

    /// 记录运行期解码/编码失败触发的自动恢复结果（保持关联到当前 `active_stream_req_id`，绝不冒充被拒绝的新请求）。
    pub(super) fn commit_runtime_recovery(
        &mut self,
        actual_codec: Codec,
        outcome: CodecOpOutcome,
        reason: CodecRestrictionReason,
        new_start_seq: Option<u64>,
    ) {
        let req_id = self.active_stream_req_id.unwrap_or(0);
        let prev_mode = self.active_mode;
        let prev_req_codec = self.manual_lock;
        match outcome {
            CodecOpOutcome::Fallback => {
                if self.manual_lock != Some(actual_codec) {
                    self.active_mode = CodecChoiceMode::Auto;
                    self.manual_lock = None;
                }
                if let Some(s) = new_start_seq {
                    self.attempt_start_seq = Some(s);
                }
                self.pending_unavailable_deadline = None;
            }
            CodecOpOutcome::Unavailable => {
                self.active_mode = CodecChoiceMode::Auto;
                self.manual_lock = None;
                self.active_stream_req_id = None;
                self.pending_unavailable_deadline = Some(Instant::now() + UNAVAILABLE_FLUSH_BUDGET);
            }
            CodecOpOutcome::Applied | CodecOpOutcome::Rejected => {}
        }
        let result = CodecOpResult {
            request_id: req_id,
            requested_mode: prev_mode,
            requested_codec: prev_req_codec,
            actual_codec,
            outcome,
            reason,
        };
        if req_id > 0 {
            if let Some(entry) = self
                .recent_results
                .iter_mut()
                .find(|(id, _, _, _)| *id == req_id)
            {
                entry.3 = result.clone();
            }
        }
        self.last_op = Some(result);
        self.state_rev = self.state_rev.saturating_add(1);
    }

    /// 仅递增 `state_rev` 通知对端最新协商快照（不改写 `last_op` 与 `attempt_start_seq`）。
    pub(super) fn bump_state_rev(&mut self) {
        self.state_rev = self.state_rev.saturating_add(1);
    }

    /// 是否有待刷出的 `Unavailable` 终态快照尚未超时（N04：防止 `step_streaming` 抢先断链丢弃结果）。
    pub(super) fn should_wait_unavailable_flush(&self, has_pending_caps: bool) -> bool {
        if !has_pending_caps {
            return false;
        }
        self.pending_unavailable_deadline
            .is_some_and(|dl| Instant::now() < dl)
    }

    /// 构造放入 `DisplayControlMsg::Capabilities.codec_choice_v1` 的权威快照。
    pub(super) fn build_host_ext(
        &self,
        active_codec: Codec,
        active_backend: Option<&str>,
        active_acceleration: CodecAccelerationEvidence,
    ) -> CodecChoiceExtField<HostCodecChoiceExt> {
        if !self.enabled {
            return CodecChoiceExtField::Absent;
        }
        let mut encode_evidence = self.host_encode_evidence.clone();
        encode_evidence.truncate(crate::display_ctrl::MAX_CODEC_EVIDENCE_ITEMS);
        CodecChoiceExtField::valid(HostCodecChoiceExt {
            version: CODEC_CHOICE_PROTOCOL_VERSION,
            scope: self.scope,
            ready: self.ready,
            acked_decode_rev: self.acked_decode_rev,
            state_rev: self.state_rev,
            active_mode: self.active_mode,
            active_codec,
            active_acceleration,
            active_backend: active_backend.and_then(sanitize_backend_label),
            start_seq: self.attempt_start_seq,
            active_stream_req_id: self.active_stream_req_id,
            encode_evidence,
            last_op: self.last_op.clone(),
        })
    }

    /// 计算单应用非弹窗窗口流应使用的安全编码格式（N06：严禁把桌面手动低分候选泄漏给无回退的窗口编码器）。
    pub(super) fn effective_window_codec(
        &self,
        desktop_active_codec: Codec,
        host_legacy_encode_caps: &[CodecCapability],
    ) -> Codec {
        if desktop_active_codec == Codec::H264 {
            return Codec::H264;
        }
        let supported_by_standard_window = host_legacy_encode_caps
            .iter()
            .any(|c| c.codec == desktop_active_codec && c.hardware);
        if supported_by_standard_window {
            desktop_active_codec
        } else {
            Codec::H264
        }
    }
}

#[cfg(test)]
#[path = "codec_choice_state_tests.rs"]
mod codec_choice_state_tests;
