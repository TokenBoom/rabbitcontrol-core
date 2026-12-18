//! 被控端握手、能力通告、鉴权状态机与忙时拒收。

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rc_net::{NetEvent, Transport};
use rc_pipeline::HostPipeline;
use rc_types::{Error, Result};

use crate::auth::{HostAuthAction, HostAuthenticator, VerifiedOwnerTicket};
use crate::proto::{AuthStatus, ControlMessage, Hello, HostFlags, SessionParams, Welcome};
use crate::{SessionState, StopReason};

use super::stream_reconfig::compute_pacing_rate_bps_for_loss;
use super::HostSession;

/// 握手等待的 poll 分片：真 transport 上单次 poll 最多阻塞这么久，
/// 分片轮转直至累计达到 `handshake_timeout`（不读墙钟的到期实现）。
const HANDSHAKE_POLL_SLICE: Duration = Duration::from_millis(50);

/// 握手期在途鉴权上下文（`Hello` 已收、尚未终局前暂存，保证 A6：
/// 鉴权未终局前零管线启动）。
pub(super) struct PendingAuth {
    auth: HostAuthenticator,
    session_id: u64,
    granted: SessionParams,
}

/// 单步鉴权动作执行结果。
pub(super) enum AuthStepOutcome {
    /// 仍在等待 `AuthResponse`、`OwnerAuthResponse` 或人工审批。
    Pending,
    /// 鉴权终局通过（`Conclude(Ok)`），调用方可落成会话。
    Accepted {
        session_id: u64,
        granted: SessionParams,
        authenticated_owner: Option<VerifiedOwnerTicket>,
    },
    /// 鉴权终局拒绝（`Conclude(Rejected)`），已尽力回发 `Welcome{Rejected}`。
    Rejected,
}

impl HostSession {
    /// 控制端在协商参数时是否允许使用 `MouseWheelPixel`（默认 `false`）。
    ///
    /// 为兼容部署在外的旧版客户端（如 `v0.2.7`，`HostFlags::KNOWN_MASK == 0x03` 拒收任何未知高位 bit），
    /// `HostSession::new` / `with_parts` 默认不在 `Welcome.host_flags` 中置 bit2；应用层通过
    /// `DisplayControlMsg::Capabilities` 协商，或受控测试/显式场景调用
    /// [`HostSession::set_supports_pixel_scroll`] 显式开启。
    pub fn set_supports_pixel_scroll(&mut self, supported: bool) {
        self.supports_pixel_scroll = supported;
    }

    /// 是否在 `Welcome.host_flags` 中通告支持接收 `ControllerMeta`（默认 `false`）。
    ///
    /// 默认关闭以兼容旧版客户端（`HostFlags::KNOWN_MASK == 0x03`）；应用层通过
    /// `DisplayControlMsg::Capabilities` 协商，或测试可通过
    /// [`HostSession::set_supports_controller_meta`] 显式开启。
    pub fn set_supports_controller_meta(&mut self, supported: bool) {
        self.supports_controller_meta = supported;
    }

    pub(super) fn capability_host_flags(&self) -> u8 {
        let mut flags = 0;
        if self.supports_pixel_scroll {
            flags |= HostFlags::SUPPORTS_PIXEL_SCROLL;
        }
        if self.supports_controller_meta {
            flags |= HostFlags::SUPPORTS_CONTROLLER_META;
        }
        flags
    }

    /// 启用或关闭按 `cfg.caps` 宽高比等比缩放协商分辨率（默认关闭）。
    ///
    /// 当 `cfg.caps` 对应真实显示器逻辑分辨率时开启，可在满足客户请求分辨率上界的
    /// 同时严格保持主显示器宽高比，避免采集侧填充黑边导致控制端光标坐标偏移。
    pub fn set_preserve_caps_aspect(&mut self, preserve: bool) {
        self.preserve_caps_aspect = preserve;
    }

    /// 在握手前刷新被控端当前显示器的逻辑分辨率能力（防止空闲监听期切换外接屏/分辨率后使用陈旧能力）。
    pub fn update_caps_resolution(&mut self, width: u32, height: u32) {
        if width >= 2 && height >= 2 {
            let even = rc_types::Resolution::new(width, height).to_even();
            self.cfg.caps.width = even.width;
            self.cfg.caps.height = even.height;
        }
    }

    /// 在握手前或运行期刷新被控端当前显示器的帧率能力上界（自动夹紧至 `1..=380`）。
    pub fn update_caps_fps(&mut self, fps: u32) {
        self.cfg.caps.fps = fps.clamp(1, 380);
    }

    /// 阻塞 accept 一个连接，随后完成 Hello/Welcome（Init→Connected→Streaming）。
    /// 返回裁定参数。Hello 违规（version≠1 等）返回 Err 且连接关闭。
    ///
    /// 底层 QUIC 等待与握手超时已解耦：`timeout` 仅约束等待入站 `Incoming` 的时长，
    /// 收到 `Incoming` 后使用 `self.cfg.handshake_timeout` 完成 QUIC 握手与引导流。
    ///
    /// T17：端点改为**借用不消耗**——Detached 期 `tick_detached` 还要用
    /// 同一端点 accept 重连/全新连接（T14 实现把它 take 走，是本卡的最小
    /// 内部修正；accept 超时后端点也可重试，行为只会更稳）。
    pub fn accept_and_handshake(&mut self, timeout: Duration) -> Result<SessionParams> {
        self.accept_and_handshake_inner(timeout, self.cfg.handshake_timeout, None)
    }

    /// 可取消的 [`Self::accept_and_handshake`] 变体（供 `host_bridge` 传入 `stop_flag`）。
    ///
    /// 等待入站 `Incoming` 使用短分片 `wait_timeout`，收到 `Incoming` 后使用
    /// `self.cfg.handshake_timeout` 作为独立 QUIC 握手预算，并在等待与握手阶段周期检查 `cancel`。
    pub fn accept_and_handshake_cancelable(
        &mut self,
        wait_timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<SessionParams> {
        self.accept_and_handshake_inner(wait_timeout, self.cfg.handshake_timeout, Some(cancel))
    }

    /// 可同时指定独立 QUIC 握手预算与取消标志的 [`Self::accept_and_handshake`] 变体。
    pub fn accept_and_handshake_with_timeout_cancelable(
        &mut self,
        wait_timeout: Duration,
        quic_handshake_timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<SessionParams> {
        self.accept_and_handshake_inner(wait_timeout, quic_handshake_timeout, Some(cancel))
    }

    fn accept_and_handshake_inner(
        &mut self,
        wait_timeout: Duration,
        quic_handshake_timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Result<SessionParams> {
        match self.state {
            SessionState::Init => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "accept_and_handshake requires Init state, got {other:?}"
                )))
            }
        }
        let transport = self
            .endpoint
            .as_ref()
            .ok_or_else(|| {
                Error::InvalidConfig("accept requires real-network construction (new)".into())
            })?
            .accept_with_handshake_timeout(wait_timeout, quic_handshake_timeout, cancel)?;
        self.peer_addr = transport.remote_addr();
        self.transport = Some(Box::new(transport));
        self.state = SessionState::Connected;
        self.handshake_inner(cancel)
    }

    /// 已连通 transport 上的握手步骤（with_parts 后由测试直接驱动）。
    /// 内部以 `handshake_timeout` 为预算 poll 等待 Hello，并在 T19 鉴权
    /// 期间每拍非阻塞轮询 `ConnectionApprover`（A6/A7/A8）。
    ///
    /// 分片轮转（每片 [`HANDSHAKE_POLL_SLICE`]）而不是读墙钟算剩余预算：
    /// 本模块不读任何时钟（见模块文档）；mock transport 忽略超时，
    /// 预置事件即刻交付，同样适用。
    pub fn handshake(&mut self) -> Result<SessionParams> {
        self.handshake_inner(None)
    }

    fn handshake_inner(&mut self, cancel: Option<&AtomicBool>) -> Result<SessionParams> {
        match self.state {
            SessionState::Connected => {}
            SessionState::Init => {
                return Err(Error::InvalidConfig(
                    "handshake before transport established (call accept_and_handshake first)"
                        .into(),
                ))
            }
            other => {
                return Err(Error::InvalidConfig(format!(
                    "handshake requires Connected state, got {other:?}"
                )))
            }
        }
        self.pending_auth = None;
        let slice = self.cfg.handshake_timeout.min(HANDSHAKE_POLL_SLICE);
        let slice_ms = slice.as_millis().max(1) as u64;
        let total_ms = self.cfg.handshake_timeout.as_millis() as u64;
        let mut rounds_left = total_ms.div_ceil(slice_ms).max(1);
        let auth_budget_ms = self
            .cfg
            .handshake_timeout
            .as_millis()
            .max(Duration::from_micros(self.cfg.auth.approval_timeout_us).as_millis())
            as u64;
        let auth_budget_rounds = auth_budget_ms.div_ceil(slice_ms).max(1) + 2;

        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Err(self.handshake_fail(Error::Network("cancelled".into())));
            }
            let events = match self
                .transport
                .as_mut()
                .expect("Connected implies transport")
                .poll(slice)
            {
                Ok(ev) => ev,
                Err(e) => return Err(self.handshake_fail(e)),
            };
            let mut polled_approval_this_tick = false;
            for ev in events {
                match ev {
                    NetEvent::Reliable(msg) => {
                        let now_us = self.now_us_u64();
                        match self.handle_handshake_reliable(&msg, now_us) {
                            Ok(AuthStepOutcome::Accepted {
                                session_id,
                                granted,
                                authenticated_owner,
                            }) => {
                                self.pending_auth = None;
                                return match self.finalize_session(session_id, granted) {
                                    Ok(actual_granted) => {
                                        self.authenticated_owner = authenticated_owner;
                                        Ok(actual_granted)
                                    }
                                    Err(e) => Err(self.handshake_fail(e)),
                                };
                            }
                            Ok(AuthStepOutcome::Rejected) => {
                                // 给真 QUIC 一个短排空窗口（MockTransport 忽略超时立即返回），
                                // 避免 CONNECTION_CLOSE 抢先覆盖在途 Welcome{Rejected}（U11）。
                                if let Some(t) = self.transport.as_mut() {
                                    let _ = t.poll(Duration::from_millis(50));
                                }
                                self.cfg.approver.cancel();
                                self.pending_auth = None;
                                self.state = SessionState::Closed;
                                self.closed_reason = Some(StopReason::Requested);
                                self.transport = None;
                                return Err(Error::Protocol {
                                    offset: 0,
                                    msg: "authentication rejected (replied Welcome{Rejected} and disconnected)"
                                        .into(),
                                });
                            }
                            Ok(AuthStepOutcome::Pending) => {
                                rounds_left = rounds_left.max(auth_budget_rounds);
                                polled_approval_this_tick = true;
                            }
                            Err(e) => return Err(self.handshake_fail(e)),
                        }
                    }
                    // S4：Streaming 之前到达的媒体/输入事件丢弃并计数，不缓存。
                    NetEvent::Datagram(_) | NetEvent::ReliableUrgent(_) => {
                        self.early_events_dropped += 1;
                    }
                    // transport 层事件，会话状态由握手推进（S4）。
                    NetEvent::Connected | NetEvent::PathChanged => {}
                    NetEvent::Disconnected { reason } => {
                        self.cfg.approver.cancel();
                        self.pending_auth = None;
                        self.state = SessionState::Closed;
                        self.closed_reason = Some(StopReason::Disconnected(reason.clone()));
                        self.transport = None;
                        return Err(Error::Network(format!(
                            "disconnected while waiting for Hello/auth: {reason}"
                        )));
                    }
                }
            }
            if !polled_approval_this_tick && self.pending_auth.is_some() {
                let now_us = self.now_us_u64();
                match self.poll_pending_auth(now_us) {
                    Ok(AuthStepOutcome::Accepted {
                        session_id,
                        granted,
                        authenticated_owner,
                    }) => {
                        self.pending_auth = None;
                        return match self.finalize_session(session_id, granted) {
                            Ok(actual_granted) => {
                                self.authenticated_owner = authenticated_owner;
                                Ok(actual_granted)
                            }
                            Err(e) => Err(self.handshake_fail(e)),
                        };
                    }
                    Ok(AuthStepOutcome::Rejected) => {
                        // 给真 QUIC 一个短排空窗口（MockTransport 忽略超时立即返回），
                        // 避免 CONNECTION_CLOSE 抢先覆盖在途 Welcome{Rejected}（U11）。
                        if let Some(t) = self.transport.as_mut() {
                            let _ = t.poll(Duration::from_millis(50));
                        }
                        self.cfg.approver.cancel();
                        self.pending_auth = None;
                        self.state = SessionState::Closed;
                        self.closed_reason = Some(StopReason::Requested);
                        self.transport = None;
                        return Err(Error::Protocol {
                            offset: 0,
                            msg: "authentication rejected (replied Welcome{Rejected} and disconnected)"
                                .into(),
                        });
                    }
                    Ok(AuthStepOutcome::Pending) => {}
                    Err(e) => return Err(self.handshake_fail(e)),
                }
            }
            if rounds_left <= 1 {
                self.cfg.approver.cancel();
                self.pending_auth = None;
                return Err(Error::Timeout(self.cfg.handshake_timeout));
            }
            rounds_left -= 1;
        }
    }

    /// 处于活跃 `Streaming` 态时非阻塞检查是否有额外直连 LAN 接入请求，并立即以 `HostBusyControlled` 拒收。
    pub fn reject_busy_incoming_once(&mut self) -> Result<bool> {
        if self.state != SessionState::Streaming {
            return Ok(false);
        }
        let Some(ep) = self.endpoint.as_ref() else {
            return Ok(false);
        };
        let mut busy_transport = match ep.try_accept_nonblocking(Duration::from_millis(200), None) {
            Ok(Some(t)) => t,
            Ok(None) => return Ok(false),
            Err(_) => return Ok(false),
        };
        let caps = self.negotiated.unwrap_or(self.cfg.caps);
        let _ =
            reject_transport_busy_controlled(&mut busy_transport, caps, Duration::from_millis(200));
        Ok(true)
    }

    /// 向当前 transport 发送一条握手/鉴权控制消息（经 reliable 流写出，遇瞬时 WouldBlock 无 poll 短重试）。
    fn send_control(&mut self, msg: &ControlMessage) -> Result<()> {
        let mut buf = Vec::new();
        msg.encode(&mut buf);
        let transport = self
            .transport
            .as_mut()
            .ok_or_else(|| Error::InvalidConfig("send_control requires a live transport".into()))?;
        crate::send_reliable_retry_no_poll(
            transport.as_mut(),
            &buf,
            crate::HANDSHAKE_RELIABLE_RETRY_WAIT,
        )
    }

    /// 尽力回发 `Welcome{auth_status: Rejected}`（A5：无原因文本上线，
    /// 区分原因已由 `HostAuthenticator` 写入本端 stderr）。
    fn send_welcome_rejected(&mut self, session_id: u64, granted: SessionParams) {
        let reject = ControlMessage::Welcome(Welcome {
            session_id,
            granted,
            auth_status: AuthStatus::Rejected,
            host_flags: HostFlags(0),
        });
        let _ = self.send_control(&reject);
    }

    /// 发送过程消息 `Welcome{auth_status: ChallengeRequired}`（`granted` 填
    /// 预裁定值，client 必须忽略）。
    fn send_welcome_challenge_required(
        &mut self,
        session_id: u64,
        granted: SessionParams,
    ) -> Result<()> {
        let msg = ControlMessage::Welcome(Welcome {
            session_id,
            granted,
            auth_status: AuthStatus::ChallengeRequired,
            host_flags: HostFlags(0),
        });
        self.send_control(&msg)
    }

    /// 握手期（Connected）收到一条 reliable 控制消息的分发。
    fn handle_handshake_reliable(&mut self, msg: &[u8], now_us: u64) -> Result<AuthStepOutcome> {
        let decoded = ControlMessage::decode(msg)?;
        if self.pending_auth.is_some() {
            match decoded {
                ControlMessage::AuthResponse(resp) => self.handle_auth_response(&resp, now_us),
                ControlMessage::OwnerAuthResponse { signature } => {
                    self.handle_owner_auth_response(&signature, now_us)
                }
                other => Err(Error::Protocol {
                    offset: 0,
                    msg: format!("unexpected control message during auth handshake: {other:?}"),
                }),
            }
        } else {
            match decoded {
                ControlMessage::Hello(hello) => self.begin_hello_auth(&hello, now_us),
                other => Err(Error::Protocol {
                    offset: 0,
                    msg: format!(
                        "expected Hello as first reliable message, got {other:?} (refusing)"
                    ),
                }),
            }
        }
    }

    /// 收到 `Hello`：参数夹紧校验 → 构造全新 [`HostAuthenticator`]（A2：每次
    /// 握手/重连全新随机盐，同时共享 `owner_replay_cache` 防重放）→ 执行决策表；
    /// `Wait` 时同拍立即 `poll_approval` 以保持无密码 + `AutoApprover` 路径仅发一条 `Welcome{Ok}`（T14 兼容）。
    pub(super) fn begin_hello_auth(
        &mut self,
        hello: &Hello,
        now_us: u64,
    ) -> Result<AuthStepOutcome> {
        let granted =
            clamp_params_with_aspect(&hello.requested, &self.cfg.caps, self.preserve_caps_aspect);
        if granted.width == 0 || granted.height == 0 || granted.fps == 0 || granted.bitrate_bps == 0
        {
            return Err(Error::Protocol {
                offset: 0,
                msg: format!(
                    "hello requested degenerate params {granted:?} \
                     (clamped to caps still zero; refusing)"
                ),
            });
        }
        let mut auth = HostAuthenticator::with_replay_cache(
            self.cfg.auth.clone(),
            Arc::clone(&self.owner_replay_cache),
        );
        let action = auth.on_hello(hello, self.peer_addr);
        match action {
            HostAuthAction::Wait => {
                // 行 1（无密码 + None）：同拍立即轮询一次 approver，使
                // AutoApprover 直接出 Conclude(Ok) 而不发 NotifyPending。
                let poll_action = auth.poll_approval(now_us, self.cfg.approver.as_mut());
                let authenticated_owner = auth.authenticated_owner().cloned();
                let concluded = auth.concluded();
                if !concluded {
                    self.pending_auth = Some(PendingAuth {
                        auth,
                        session_id: hello.session_id,
                        granted,
                    });
                }
                self.apply_auth_action(poll_action, hello.session_id, granted, authenticated_owner)
            }
            other => {
                let authenticated_owner = auth.authenticated_owner().cloned();
                let concluded = auth.concluded();
                if !concluded {
                    self.pending_auth = Some(PendingAuth {
                        auth,
                        session_id: hello.session_id,
                        granted,
                    });
                }
                self.apply_auth_action(other, hello.session_id, granted, authenticated_owner)
            }
        }
    }

    /// 收到 `AuthResponse`：校验 proof；通过后同拍立即 `poll_approval`。
    pub(super) fn handle_auth_response(
        &mut self,
        resp: &crate::proto::AuthResponse,
        now_us: u64,
    ) -> Result<AuthStepOutcome> {
        let (action, session_id, granted, authenticated_owner) = {
            let Some(pending) = self.pending_auth.as_mut() else {
                return Err(Error::Protocol {
                    offset: 0,
                    msg: "received AuthResponse without active auth handshake".into(),
                });
            };
            let first = pending.auth.on_auth_response(resp);
            let final_action = if first == HostAuthAction::Wait {
                pending
                    .auth
                    .poll_approval(now_us, self.cfg.approver.as_mut())
            } else {
                first
            };
            (
                final_action,
                pending.session_id,
                pending.granted,
                pending.auth.authenticated_owner().cloned(),
            )
        };
        if self
            .pending_auth
            .as_ref()
            .is_some_and(|p| p.auth.concluded())
        {
            self.pending_auth = None;
        }
        self.apply_auth_action(action, session_id, granted, authenticated_owner)
    }

    /// 收到 `OwnerAuthResponse`：校验 PoP 签名；通过即直接 `Conclude(Ok)`，免密码免审批。
    pub(super) fn handle_owner_auth_response(
        &mut self,
        signature: &[u8],
        _now_us: u64,
    ) -> Result<AuthStepOutcome> {
        let (action, session_id, granted, authenticated_owner) = {
            let Some(pending) = self.pending_auth.as_mut() else {
                return Err(Error::Protocol {
                    offset: 0,
                    msg: "received OwnerAuthResponse without active auth handshake".into(),
                });
            };
            let act = pending.auth.on_owner_auth_response(signature);
            (
                act,
                pending.session_id,
                pending.granted,
                pending.auth.authenticated_owner().cloned(),
            )
        };
        if self
            .pending_auth
            .as_ref()
            .is_some_and(|p| p.auth.concluded())
        {
            self.pending_auth = None;
        }
        self.apply_auth_action(action, session_id, granted, authenticated_owner)
    }

    /// 每拍非阻塞轮询在途人工审批（A7/A8）。
    pub(super) fn poll_pending_auth(&mut self, now_us: u64) -> Result<AuthStepOutcome> {
        let (action, session_id, granted, authenticated_owner) = {
            let Some(pending) = self.pending_auth.as_mut() else {
                return Ok(AuthStepOutcome::Pending);
            };
            if pending.auth.concluded() {
                return Ok(AuthStepOutcome::Pending);
            }
            let act = pending
                .auth
                .poll_approval(now_us, self.cfg.approver.as_mut());
            (
                act,
                pending.session_id,
                pending.granted,
                pending.auth.authenticated_owner().cloned(),
            )
        };
        if self
            .pending_auth
            .as_ref()
            .is_some_and(|p| p.auth.concluded())
        {
            self.pending_auth = None;
        }
        self.apply_auth_action(action, session_id, granted, authenticated_owner)
    }

    /// 将 [`HostAuthAction`] 翻译为线上消息（不启动管线、不断开连接，由调用方按
    /// [`AuthStepOutcome`] 推进状态）。
    fn apply_auth_action(
        &mut self,
        action: HostAuthAction,
        session_id: u64,
        granted: SessionParams,
        authenticated_owner: Option<VerifiedOwnerTicket>,
    ) -> Result<AuthStepOutcome> {
        match action {
            HostAuthAction::Wait => Ok(AuthStepOutcome::Pending),
            HostAuthAction::NotifyPending => {
                self.send_welcome_challenge_required(session_id, granted)?;
                Ok(AuthStepOutcome::Pending)
            }
            HostAuthAction::Challenge(ch) => {
                // 顺序固定：先过程 Welcome{ChallengeRequired}，再 AuthChallenge。
                self.send_welcome_challenge_required(session_id, granted)?;
                self.send_control(&ControlMessage::AuthChallenge(ch))?;
                Ok(AuthStepOutcome::Pending)
            }
            HostAuthAction::Conclude(AuthStatus::Ok) => Ok(AuthStepOutcome::Accepted {
                session_id,
                granted,
                authenticated_owner,
            }),
            HostAuthAction::Conclude(AuthStatus::Rejected)
            | HostAuthAction::Conclude(AuthStatus::ChallengeRequired) => {
                self.send_welcome_rejected(session_id, granted);
                Ok(AuthStepOutcome::Rejected)
            }
        }
    }

    /// 鉴权终局通过后落成会话（A6：管线只在此处启动）：
    /// 建管线 → 发终局 `Welcome{Ok}` → 状态迁移到 Streaming。
    pub(super) fn finalize_session(
        &mut self,
        session_id: u64,
        mut granted: SessionParams,
    ) -> Result<SessionParams> {
        self.close_all_window_streams();
        self.shared_frame_seq = Arc::new(AtomicU64::new(0));
        self.session_id = Some(session_id);

        // 裁定管线配置（模板 + 裁定值覆盖），先建管线再回 Welcome——
        // 管线构造失败时对端拿到的是断开而不是无法兑现的裁定。
        let mut pcfg = self.cfg.pipeline.clone();
        pcfg.resolution = rc_types::Resolution::new(granted.width, granted.height);
        pcfg.fps = granted.fps;
        pcfg.bitrate_bps = granted.bitrate_bps;
        // N2 数据报预算：真 QUIC 的单个数据报（32B 包头 + 媒体片）≤
        // `mtu - QUIC_OVERHEAD`（默认 1152），分片预算必须再扣包头——
        // 模板默认的 1200 会产出 1232B 数据报，被 send_datagram 整批拒收
        // （T18 实测的多包大帧空档）。会话层不启用 FEC，用普通预算
        // `max_media_payload(DEFAULT_SESSION_MTU) = 1120` 即可；M3-1 启用
        // FEC 时应切换 `max_media_payload_with_fec`（1088，冗余包自带的
        // 32B 包头要另留预算，见 rc-net 该函数文档）。
        // 此处覆盖对默认工厂与两个注入工厂（闭包收到的就是这份 pcfg）
        // 一体生效。
        pcfg.max_packet_payload = self.effective_max_packet_payload();
        pcfg.validate()?;

        // T17：重建工厂优先（饱和刷新 / 全新 Hello 的脚本化路径）；否则与
        // 首次握手同一构造路径（注入后端 → auto 工厂选择，坑 4 节流）。
        // T18：带裁定参数的工厂最优先（CLI 的 fake 静止栈 / real 严格后端）。
        let pipeline_opt = if self.defer_initial_pipeline_start {
            None
        } else {
            let mut pipeline = if let Some(f) = self.pipeline_factory_for.as_mut() {
                f(&pcfg)?
            } else {
                match self.pipeline_factory.as_mut() {
                    Some(f) => f()?,
                    None => {
                        let (capture, encoder) = match self.backends.take() {
                            Some(b) => b,
                            None => (
                                rc_pipeline::select_capture(&pcfg)?,
                                rc_pipeline::select_encoder(&pcfg)?,
                            ),
                        };
                        HostPipeline::with_backends_paced(
                            pcfg,
                            capture,
                            encoder,
                            self.cfg.pace_capture,
                        )?
                    }
                }
            };
            pipeline.set_clock(Arc::clone(&self.clock));
            pipeline.set_shared_frame_seq(Arc::clone(&self.shared_frame_seq));
            pipeline.attach_shared_wake(Arc::clone(&self.shared_wake));
            let effective_fps = pipeline.effective_fps();
            if effective_fps > 0 {
                granted.fps = effective_fps;
            }
            Some(pipeline)
        };

        // T17（R6）/发现 6：饱和刷新后的新会话置 bit1（时钟纪元已重置）；
        // 普通全新连接为 0。**发出 Welcome 不即刻消费**——Welcome 可能随
        // 连接一起丢失，对端重试的第二个 Welcome 缺 bit1 会被强拒死锁
        //(client 侧 `refresh_pending && !bit1` 即 Err)；消费点移到「进入
        // Streaming 后收到对端后续证据」或 resume 命中（见
        // `pending_epoch_reset` 字段文档），期间重试 Hello 持续带 bit1。
        let epoch_bit = if self.pending_epoch_reset {
            HostFlags::CLOCK_EPOCH_RESET
        } else {
            0
        };
        let host_flags = HostFlags(epoch_bit | self.capability_host_flags());
        let welcome = ControlMessage::Welcome(Welcome {
            session_id,
            granted,
            auth_status: AuthStatus::Ok,
            host_flags,
        });
        let pacing_bps =
            compute_pacing_rate_bps_for_loss(granted.bitrate_bps, self.fec_smoothed_loss);
        if let Some(t) = self.transport.as_mut() {
            t.set_pacing_rate(pacing_bps);
        }
        self.last_applied_pacing_bps = pacing_bps;
        self.send_control(&welcome)?;

        let started_now = pipeline_opt.is_some();
        self.pipeline = pipeline_opt;
        self.negotiated = Some(granted);
        self.negotiated_bitrate_cap = Some(granted.bitrate_bps);
        self.state = SessionState::Streaming;
        // T17：新管线落成——代数 +1、存活标记置位；延迟建流态暂不计代数，待首建落盘后递增。
        if started_now {
            self.pipeline_generation = self.pipeline_generation.saturating_add(1);
            self.pipeline_alive = true;
            self.pending_initial_pipeline = false;
            self.pending_epoch_first_pipeline = false;
        } else {
            self.pipeline_alive = false;
            self.pending_initial_pipeline = true;
            self.pending_epoch_first_pipeline = true;
        }
        self.bye_sent = false;
        // 新客户端落成全新会话时清零回绕协商态，须由新客户端通过带内能力重新确认。
        self.clock_wrap_safe = false;
        // 发现 4：新会话落成即重锚刷新基准——第二纪元的会话钟由驱动器
        // 归零/重锚后从小值起算，wrapping 纪元差以本会话为零点起算，
        // 下一轮刷新照常在阈值线触发（也消除 Detached 等待期时钟回跳
        // 造成的纪元差越线误判——配合 check_refresh 的在途抑制）。
        self.refresh_base_us = Some((self.clock)());
        // 发现 5：全新会话建立同样重开保持窗口（下一轮断线重新起算）。
        self.resume_window.reopen();
        // 发现 7：不复用上一会话的 SetBitrate 记账——current_bitrate
        // 归 None（回落到本会话协商值；resume 路径不经此处，计数延续）。
        self.current_bitrate = None;
        self.last_manual_bitrate = None;
        self.last_manual_bitrate_gen = 0;
        self.last_remote_probe_bitrate = None;
        self.last_frame_sent_at = None;
        self.last_frame_sent_tx_dropped = 0;
        self.active_codec = self.cfg.pipeline.codec;
        self.target_display_id = self.cfg.pipeline.display_id;
        self.target_shows_cursor = self.cfg.pipeline.shows_cursor;
        self.live_display_id = self.cfg.pipeline.display_id;
        self.live_shows_cursor = self.cfg.pipeline.shows_cursor;
        // 发现 8：全新会话（非 resume）关键批计数归零——client 侧同一
        // session_id 换新后计数也从 1 起，两侧 InputAck `key_batch_seq`
        // 口径对齐；resume 路径不经此处，计数延续。
        self.key_batches_total = 0;
        self.frame_seq_offset = 0;
        self.last_sent_frame_seq = None;
        self.accepted_desktop_seqs.clear();
        self.capture_recoverable_encode_errors = false;
        self.encoded_frames_offset = 0;
        self.fec_smoothed_loss = 0.0;
        self.last_tx_loss_rate = 0.0;
        self.fec_active = false;
        self.desktop_tx_drain_pending = false;
        self.last_fec_sample_us = None;
        if self.window_streams.is_empty() {
            self.may_have_foreign_queued_media = false;
        }
        self.last_applied_pacing_bps = 0;
        self.desktop_applied_bitrate_bps = None;
        self.last_idr_sent_at = None;
        self.deferred_idr_request = false;
        self.deferred_idr_reason = None;
        // H6：新会话落成重置剪贴板纪元态（避免跨纪元时钟归零卡死节流窗口）。
        self.reset_clipboard_epoch();
        self.clear_pending_critical_controls();
        self.tool_rx.clear();
        self.rejected_tool_channels.clear();
        self.audio_ctrl_rx = None;
        self.tool_rx_overflow_dropped = 0;
        self.audio_rx.clear();
        self.controller_meta = None;
        self.media_paused = false;
        self.allow_stream_b_window_events = false;
        self.allow_stream_b_unicode_text = false;
        self.stream_b_caps_explicit = false;
        self.stream_b_target_window = 0;
        self.last_client_rx_us = Some(self.now_us_u64());
        self.last_peer_ip = self
            .transport
            .as_ref()
            .and_then(|t| t.remote_addr())
            .map(|a| a.ip().to_canonical());
        self.detached_resume_failures = 0;
        Ok(granted)
    }

    /// 握手失败的收尾：撤销在途审批、清理全部窗口流、关闭连接并返回原错误（auth 拒绝路径已自关）。
    fn handshake_fail(&mut self, e: Error) -> Error {
        self.cfg.approver.cancel();
        self.close_all_window_streams();
        self.pending_auth = None;
        self.detached_candidate_deadline_us = None;
        self.detached_resume_failures = 0;
        self.last_client_rx_us = None;
        self.clear_pending_critical_controls();
        self.tool_rx.clear();
        self.rejected_tool_channels.clear();
        self.audio_ctrl_rx = None;
        self.audio_rx.clear();
        self.controller_meta = None;
        if self.state != SessionState::Closed {
            self.state = SessionState::Closed;
            self.closed_reason = Some(StopReason::Disconnected(format!("handshake failed: {e}")));
            self.transport = None;
        }
        e
    }
}

/// 向已有活跃控制端冲突的额外入站传输发送 `Welcome{Rejected, HostFlags::BUSY_CONTROLLED}` 并短排空后返回。
pub fn reject_transport_busy_controlled(
    transport: &mut dyn Transport,
    caps: SessionParams,
    poll_timeout: Duration,
) -> Result<()> {
    reject_transport_busy_controlled_cancelable(transport, caps, poll_timeout, None)
}

/// 可取消版本的 [`reject_transport_busy_controlled`]（供后台拒忙辅助线程在会话退出/切换时即时中断）。
pub fn reject_transport_busy_controlled_cancelable(
    transport: &mut dyn Transport,
    caps: SessionParams,
    poll_timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> Result<()> {
    let slice = if cancel.is_some() {
        poll_timeout
            .min(HANDSHAKE_POLL_SLICE)
            .min(Duration::from_millis(20))
    } else {
        poll_timeout.min(HANDSHAKE_POLL_SLICE)
    };
    let deadline = std::time::Instant::now() + poll_timeout;
    let mut hello_sid: Option<u64> = None;

    while hello_sid.is_none() {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(Error::Network("cancelled".into()));
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            break;
        }
        let step = slice.min(deadline - now);
        let t_start = std::time::Instant::now();
        let events = transport.poll(step)?;
        let empty = events.is_empty();
        for ev in events {
            match ev {
                NetEvent::Reliable(bytes) => match ControlMessage::decode(&bytes) {
                    Ok(ControlMessage::Hello(hello)) => {
                        hello_sid = Some(hello.session_id);
                        break;
                    }
                    Ok(ControlMessage::ReconnectRequest { session_id, .. }) => {
                        hello_sid = Some(session_id);
                        break;
                    }
                    _ => {
                        return Err(Error::Protocol {
                            offset: 0,
                            msg: "unexpected reliable message before Hello/ReconnectRequest on busy transport"
                                .into(),
                        });
                    }
                },
                NetEvent::Disconnected { reason } => {
                    return Err(Error::Network(reason));
                }
                NetEvent::Connected
                | NetEvent::PathChanged
                | NetEvent::Datagram(_)
                | NetEvent::ReliableUrgent(_) => {}
            }
        }
        if hello_sid.is_none() && empty && t_start.elapsed() < Duration::from_millis(1) {
            std::thread::sleep(
                Duration::from_millis(2)
                    .min(deadline.saturating_duration_since(std::time::Instant::now())),
            );
        }
    }

    let session_id = hello_sid.ok_or(Error::Timeout(poll_timeout))?;
    let reject = ControlMessage::Welcome(Welcome {
        session_id,
        granted: caps,
        auth_status: AuthStatus::Rejected,
        host_flags: HostFlags(HostFlags::BUSY_CONTROLLED),
    });
    let mut buf = Vec::new();
    reject.encode(&mut buf);
    crate::send_reliable_retry_no_poll(transport, &buf, crate::HANDSHAKE_RELIABLE_RETRY_WAIT)?;

    drain_transport_until_quiet_or_disconnected(transport, Duration::from_millis(50));
    Ok(())
}

/// 在不适合发送 `BUSY_CONTROLLED` 的冲突/接管窗口内，向已 accept 的入站传输显式发送 `Bye(reason)` 并短排空。
pub fn send_bye_and_drain(
    transport: &mut dyn Transport,
    reason: crate::proto::ByeReason,
) -> Result<()> {
    let mut buf = Vec::new();
    ControlMessage::Bye { reason }.encode(&mut buf);
    crate::send_reliable_drain_shutdown(transport, &buf, crate::SHUTDOWN_RELIABLE_DRAIN_WAIT)?;
    drain_transport_until_quiet_or_disconnected(transport, Duration::from_millis(50));
    Ok(())
}

/// 在给定短窗口内持续排空传输层事件，直至链接静默（`poll` 返回空）、
/// 对端断开（`NetEvent::Disconnected`）、传输报错或截止时间到达。
///
/// 不设固定迭代次数上限，防止客户端高频上行输入/心跳包提前耗尽轮次导致
/// 在途控制帧（如 `ByeReason::Preempted` 或 `Welcome{Rejected}`）被 `CONNECTION_CLOSE` 抢断。
pub(super) fn drain_transport_until_quiet_or_disconnected(
    transport: &mut dyn Transport,
    window: Duration,
) {
    let deadline = std::time::Instant::now() + window;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match transport.poll(remaining) {
            Ok(ev) if ev.is_empty() => break,
            Ok(ev) => {
                if ev
                    .iter()
                    .any(|e| matches!(e, rc_net::NetEvent::Disconnected { .. }))
                {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

/// 在最大包络 `(max_w, max_h)` 内按 `(aspect_w, aspect_h)` 等比缩放并偶数对齐，
/// 使输出宽高既不超过包络又保持与源显示器一致的宽高比（避免采集层补黑边）。
fn fit_even_preserving_aspect(
    max_w: u32,
    max_h: u32,
    aspect_w: u32,
    aspect_h: u32,
) -> rc_types::Resolution {
    if max_w < 2 || max_h < 2 || aspect_w == 0 || aspect_h == 0 {
        return rc_types::Resolution::new(max_w, max_h).to_even();
    }
    let max_even_w = max_w & !1;
    let max_even_h = max_h & !1;
    if u64::from(max_w) * u64::from(aspect_h) <= u64::from(max_h) * u64::from(aspect_w) {
        // 宽度受限：以最大偶宽为准，等比求最接近的偶高
        let w = max_even_w;
        let ideal_h = (f64::from(w) * f64::from(aspect_h) / f64::from(aspect_w)).round() as u32;
        let h = ((ideal_h + 1) & !1).min(max_even_h).max(2);
        rc_types::Resolution::new(w, h)
    } else {
        // 高度受限：以最大偶高为准，等比求最接近的偶宽
        let h = max_even_h;
        let ideal_w = (f64::from(h) * f64::from(aspect_w) / f64::from(aspect_h)).round() as u32;
        let w = ((ideal_w + 1) & !1).min(max_even_w).max(2);
        rc_types::Resolution::new(w, h)
    }
}

/// 把 client 请求参数逐字段 min 夹紧到 host 能力，分辨率过 `to_even`（S2）；
/// 当 `requested` 为 `0×0` 时表示「按被控端当前分辨率建立首帧协商」（直接采用 `caps` 宽高）。
/// 当 `preserve_caps_aspect == true` 时在夹紧包络内保持 `caps` 的宽高比。
pub(super) fn clamp_params_with_aspect(
    requested: &SessionParams,
    caps: &SessionParams,
    preserve_caps_aspect: bool,
) -> SessionParams {
    let res = if requested.width == 0 && requested.height == 0 {
        rc_types::Resolution::new(caps.width, caps.height).to_even()
    } else {
        let max_w = requested.width.min(caps.width);
        let max_h = requested.height.min(caps.height);
        if preserve_caps_aspect {
            fit_even_preserving_aspect(max_w, max_h, caps.width, caps.height)
        } else {
            rc_types::Resolution::new(max_w, max_h).to_even()
        }
    };
    SessionParams {
        width: res.width,
        height: res.height,
        fps: requested.fps.min(caps.fps),
        bitrate_bps: requested.bitrate_bps.min(caps.bitrate_bps),
    }
}
