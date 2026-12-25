use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rc_net::quic::QuicEndpoint;
use rc_net::{NetConfig, NetEvent, Role, Transport};
use rc_pipeline::ControllerPipeline;
use rc_types::{Error, Result};

use super::{AuthPhase, ClientSession, ControlFlow};
use crate::auth::{ClientAuthAction, ClientAuthenticator};
use crate::proto::{self, AuthStatus, ControlMessage, Hello, SessionParams};
use crate::{SessionState, StopReason};

/// 握手等待的 poll 分片（与 host 侧同一手法：不读墙钟的到期实现）。
const HANDSHAKE_POLL_SLICE: Duration = Duration::from_millis(50);

/// 单步握手消息处理结果。
enum ClientHandshakeStep {
    /// 鉴权进行中（已收到过程 Welcome 或已发出 AuthResponse，继续等待终局）。
    Authenticating,
    /// 终局成功（收到 `Welcome{Ok}`，携带裁定参数与像素滚轮/控制端元数据能力位）。
    Done(SessionParams, bool, bool),
}

impl ClientSession {
    /// connect + Hello/Welcome（Init→Connected→Streaming），返回裁定参数。
    ///
    /// T17：真网络构造的端点**留存复用**（坑 7：重连需要同一
    /// QuicEndpoint 的连接上下文；T14 实现把它当局部变量丢掉，是本卡的
    /// 最小内部修正）。注入了 connect 工厂（测试接缝）则连接来自工厂。
    pub fn connect_and_handshake(&mut self) -> Result<SessionParams> {
        match self.state {
            SessionState::Init => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "connect_and_handshake requires Init state, got {other:?}"
                )))
            }
        }
        let transport = self.open_connection()?;
        self.transport = Some(transport);
        self.state = SessionState::Connected;
        self.handshake()
    }

    /// 建立一条到对端的连接（connect_and_handshake 与重连共用）：
    /// connect 工厂优先（测试接缝）；否则经留存的端点 connect（首次
    /// 调用时惰性建端点并留存）。
    pub(super) fn open_connection(&mut self) -> Result<Box<dyn Transport>> {
        if let Some(f) = self.connect_factory.as_mut() {
            return f();
        }
        let certs = rc_net::quic::Identity::certs_from_pem(&self.server_cert_pem)?;
        if certs.is_empty() {
            return Err(Error::InvalidConfig(
                "server_cert_pem contains no certificates".into(),
            ));
        }
        let peer_addr = match self.cfg.peer_addr {
            SocketAddr::V4(v4) => SocketAddr::V4(v4),
            SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
                Some(v4) => SocketAddr::new(std::net::IpAddr::V4(v4), v6.port()),
                None => SocketAddr::V6(v6),
            },
        };
        if self.retained_endpoint.is_none() {
            let local_addr = if peer_addr.is_ipv6() {
                SocketAddr::from(([0u16; 8], 0))
            } else {
                SocketAddr::from(([0u8; 4], 0))
            };
            let net = NetConfig {
                role: Role::Controller,
                local_addr,
                peer_addr: Some(peer_addr),
                mtu: self.cfg.mtu,
            };
            let ep = if self.cert_pem.is_empty() && self.key_pem.is_empty() {
                QuicEndpoint::new_client(&net)?
            } else {
                let identity = rc_net::quic::Identity::from_pem(&self.cert_pem, &self.key_pem)?;
                QuicEndpoint::new(&net, &identity)?
            };
            self.retained_endpoint = Some(ep);
        }
        let endpoint = self.retained_endpoint.as_ref().expect("上面刚建/已留存");
        let transport = endpoint.connect(
            peer_addr,
            &certs,
            &self.server_name,
            self.cfg.connect_timeout,
        )?;
        Ok(Box::new(transport))
    }

    pub(super) fn drain_post_welcome_events(
        &mut self,
        ev_iter: impl Iterator<Item = NetEvent>,
    ) -> Result<()> {
        for trailing in ev_iter {
            match trailing {
                NetEvent::Reliable(extra) => match self.dispatch_control(&extra) {
                    Ok(ControlFlow::Handled) => {}
                    Ok(ControlFlow::Bye(reason)) => {
                        self.stop_with(StopReason::ByeReceived(reason), None);
                        return Err(Error::Network(format!(
                            "peer closed right after Welcome: {reason:?}"
                        )));
                    }
                    Err(e) => {
                        self.stop_with(StopReason::Disconnected(e.to_string()), None);
                        return Err(e);
                    }
                },
                NetEvent::Disconnected { reason } => {
                    self.stop_with(StopReason::Disconnected(reason.clone()), None);
                    return Err(Error::Network(reason));
                }
                NetEvent::PathChanged => {
                    self.rstats.path_changes += 1;
                }
                NetEvent::Connected => {}
                NetEvent::Datagram(_) | NetEvent::ReliableUrgent(_) => {
                    self.early_events_dropped += 1;
                }
            }
        }
        Ok(())
    }

    /// 已连通 transport 上的握手步骤：发 Hello（鉴权位来自 [`ClientAuthenticator`]，
    /// A1：密码绝不进 Hello）→ 进内部 `Authenticating` 子态 → poll 等 `Welcome` /
    /// `AuthChallenge`（A5/A6/A7）→ 终局 `Welcome{Ok}` 后才以裁定参数建管线
    /// （`ControllerPipeline::with_backends`）。
    pub fn handshake(&mut self) -> Result<SessionParams> {
        match self.state {
            SessionState::Connected => {}
            SessionState::Init => {
                return Err(Error::InvalidConfig(
                    "handshake before transport established (call connect_and_handshake first)"
                        .into(),
                ))
            }
            other => {
                return Err(Error::InvalidConfig(format!(
                    "handshake requires Connected state, got {other:?}"
                )))
            }
        }
        // T19（A1/A2）：构造全新 ClientAuthenticator，鉴权位来自 hello_auth()（密码绝不进 Hello）。
        self.handshake_entered_auth = false;
        self.handshake_busy_controlled = false;
        let mut auth =
            ClientAuthenticator::with_session_id(self.cfg.auth.clone(), self.session_id_current);
        let (auth_method, auth_payload) = auth.hello_auth();
        // 发 Hello（S3：请求参数原样上送，裁定以 Welcome 回值为准）。
        let hello = ControlMessage::Hello(Hello {
            version: proto::PROTOCOL_VERSION,
            session_id: self.session_id_current,
            requested: self.cfg.requested,
            auth_method,
            auth_payload,
        });
        let mut buf = Vec::new();
        hello.encode(&mut buf);
        if let Err(e) = crate::send_reliable_retry_no_poll(
            self.transport
                .as_mut()
                .expect("Connected implies transport")
                .as_mut(),
            &buf,
            crate::HANDSHAKE_RELIABLE_RETRY_WAIT,
        ) {
            return Err(self.handshake_fail(e));
        }
        auth.on_hello_sent(self.now_us_u64());
        self.auth_phase = AuthPhase::Authenticating(auth);

        let slice = self.cfg.handshake_timeout.min(HANDSHAKE_POLL_SLICE);
        let slice_ms = slice.as_millis().max(1) as u64;
        let total_ms = self.cfg.handshake_timeout.as_millis() as u64;
        let mut rounds_left = total_ms.div_ceil(slice_ms).max(1);
        let auth_budget_ms = self
            .cfg
            .handshake_timeout
            .as_millis()
            .max(Duration::from_micros(self.cfg.auth.auth_timeout_us).as_millis())
            as u64;
        let auth_budget_rounds = auth_budget_ms.div_ceil(slice_ms).max(1) + 2;

        loop {
            let events = match self
                .transport
                .as_mut()
                .expect("Connected implies transport")
                .poll(slice)
            {
                Ok(ev) => ev,
                Err(e) => return Err(self.handshake_fail(e)),
            };
            let mut ev_iter = events.into_iter();
            while let Some(ev) = ev_iter.next() {
                match ev {
                    NetEvent::Reliable(msg) => {
                        match self.handle_handshake_reliable(&msg) {
                            Ok(ClientHandshakeStep::Done(
                                granted,
                                supports_pixel_scroll,
                                supports_controller_meta,
                            )) => {
                                self.auth_phase = AuthPhase::Idle;
                                if let Err(e) = self.finalize_handshake(
                                    granted,
                                    supports_pixel_scroll,
                                    supports_controller_meta,
                                ) {
                                    return Err(self.handshake_fail(e));
                                }
                                // 同批中 Welcome 之后紧随到达的控制帧（例如初始 DisplayConfig ToolChannel）
                                // 必须立即交付到 Streaming 控制分发，防止被提前 return 丢弃。
                                self.drain_post_welcome_events(ev_iter)?;
                                return Ok(granted);
                            }
                            Ok(ClientHandshakeStep::Authenticating) => {
                                // 进入挑战/等待人工确认窗口：放宽轮询预算以覆盖 auth_timeout_us。
                                rounds_left = rounds_left.max(auth_budget_rounds);
                            }
                            Err(e) => return Err(self.handshake_fail(e)),
                        }
                    }
                    // S4：Streaming 之前到达的媒体/输入事件丢弃并计数，不缓存。
                    NetEvent::Datagram(_) | NetEvent::ReliableUrgent(_) => {
                        self.early_events_dropped += 1;
                    }
                    NetEvent::Connected | NetEvent::PathChanged => {}
                    NetEvent::Disconnected { reason } => {
                        self.auth_phase = AuthPhase::Idle;
                        self.state = SessionState::Closed;
                        self.closed_reason = Some(StopReason::Disconnected(reason.clone()));
                        self.transport = None;
                        return Err(Error::Network(format!(
                            "disconnected while waiting for Welcome: {reason}"
                        )));
                    }
                }
            }
            // A7：每拍复核注入时钟口径的鉴权超时窗口。
            let now_us = self.now_us_u64();
            if let AuthPhase::Authenticating(ref mut auth) = self.auth_phase {
                if auth.poll_timeout(now_us) {
                    let timeout = Duration::from_micros(self.cfg.auth.auth_timeout_us);
                    eprintln!(
                        "[rc-session/auth] client authentication timed out after {timeout:?}"
                    );
                    return Err(self.handshake_fail(Error::Timeout(timeout)));
                }
            }
            if rounds_left <= 1 {
                return Err(self.handshake_fail(Error::Timeout(self.cfg.handshake_timeout)));
            }
            rounds_left -= 1;
        }
    }

    /// 握手期（Authenticating 子态）收到一条 reliable 控制消息的处理（T19）。
    fn handle_handshake_reliable(&mut self, msg: &[u8]) -> Result<ClientHandshakeStep> {
        let decoded = ControlMessage::decode(msg)?;
        match decoded {
            ControlMessage::Welcome(welcome) => {
                self.handshake_entered_auth = true;
                // S3：session_id 必须回显当前会话号（含过程 Welcome）。
                if welcome.session_id != self.session_id_current {
                    return Err(Error::Protocol {
                        offset: 0,
                        msg: format!(
                            "welcome session_id {} does not echo local {} (refusing)",
                            welcome.session_id, self.session_id_current
                        ),
                    });
                }
                let action = match &mut self.auth_phase {
                    AuthPhase::Authenticating(auth) => auth.on_welcome(&welcome),
                    AuthPhase::Idle => ClientAuthAction::Failed(
                        "protocol violation: received Welcome without active auth state".into(),
                    ),
                };
                match action {
                    ClientAuthAction::Done => Ok(ClientHandshakeStep::Done(
                        welcome.granted,
                        welcome.host_flags.supports_pixel_scroll(),
                        welcome.host_flags.supports_controller_meta(),
                    )),
                    ClientAuthAction::Waiting => {
                        // 过程 Welcome{ChallengeRequired}：显式忽略 granted（坑 5），
                        // 不建管线（A6），保持 Authenticating 子态。
                        Ok(ClientHandshakeStep::Authenticating)
                    }
                    ClientAuthAction::Failed(reason) => {
                        if welcome.auth_status == AuthStatus::Rejected
                            && welcome.host_flags.busy_controlled()
                        {
                            self.handshake_busy_controlled = true;
                        }
                        eprintln!("[rc-session/auth] client authentication failed: {reason}");
                        Err(Error::Protocol {
                            offset: 0,
                            msg: reason,
                        })
                    }
                    ClientAuthAction::Respond(_) | ClientAuthAction::RespondOwner(_) => {
                        Err(Error::Protocol {
                            offset: 0,
                            msg: "unexpected Respond action from on_welcome".into(),
                        })
                    }
                }
            }
            ControlMessage::Bye { reason } => {
                self.stop_with(StopReason::ByeReceived(reason), None);
                Err(Error::Network(format!(
                    "host sent Bye({reason:?}) during handshake"
                )))
            }
            ControlMessage::AuthChallenge(ch) => {
                self.handshake_entered_auth = true;
                let action = match &mut self.auth_phase {
                    AuthPhase::Authenticating(auth) => auth.on_challenge(&ch),
                    AuthPhase::Idle => ClientAuthAction::Failed(
                        "protocol violation: received AuthChallenge without active auth state"
                            .into(),
                    ),
                };
                match action {
                    ClientAuthAction::Respond(resp) => {
                        let mut buf = Vec::new();
                        ControlMessage::AuthResponse(resp).encode(&mut buf);
                        crate::send_reliable_retry_no_poll(
                            self.transport
                                .as_mut()
                                .expect("Connected implies transport")
                                .as_mut(),
                            &buf,
                            crate::HANDSHAKE_RELIABLE_RETRY_WAIT,
                        )?;
                        Ok(ClientHandshakeStep::Authenticating)
                    }
                    ClientAuthAction::RespondOwner(signature) => {
                        let mut buf = Vec::new();
                        ControlMessage::OwnerAuthResponse { signature }.encode(&mut buf);
                        crate::send_reliable_retry_no_poll(
                            self.transport
                                .as_mut()
                                .expect("Connected implies transport")
                                .as_mut(),
                            &buf,
                            crate::HANDSHAKE_RELIABLE_RETRY_WAIT,
                        )?;
                        Ok(ClientHandshakeStep::Authenticating)
                    }
                    ClientAuthAction::Failed(reason) => {
                        eprintln!("[rc-session/auth] client authentication failed: {reason}");
                        Err(Error::Protocol {
                            offset: 0,
                            msg: reason,
                        })
                    }
                    ClientAuthAction::Done | ClientAuthAction::Waiting => Err(Error::Protocol {
                        offset: 0,
                        msg: "unexpected action from on_challenge".into(),
                    }),
                }
            }
            other => Err(Error::Protocol {
                offset: 0,
                msg: format!(
                    "expected Welcome or AuthChallenge during handshake, got {other:?} (refusing)"
                ),
            }),
        }
    }

    /// 鉴权终局通过后建管线并迁移到 Streaming（A6：管线只在此处启动）。
    fn finalize_handshake(
        &mut self,
        granted: SessionParams,
        supports_pixel_scroll: bool,
        supports_controller_meta: bool,
    ) -> Result<()> {
        let mut pipeline = self.build_controller_pipeline(granted)?;
        pipeline.set_clock(Arc::clone(&self.clock));
        pipeline.set_recoverable_decode_errors(self.recoverable_decode_errors);

        self.pipeline = Some(pipeline);
        self.negotiated = Some(granted);
        self.tracker
            .set_max_partials(crate::watchdog::desktop_tracker_max_partials_for_fps(
                granted.fps,
            ));
        self.manual_bitrate_cap = None;
        self.peer_supports_pixel_scroll = supports_pixel_scroll;
        self.peer_supports_controller_meta = supports_controller_meta;
        self.state = SessionState::Streaming;
        // T17：首建管线代数 +1（与重建同口径）。
        self.pipeline_generation += 1;
        // T16（W1）：进入 Streaming 即锚定看门狗基线——首帧迟到（如首个
        // IDR 被丢）同样能触发恢复，不等首帧到达才武装。
        self.confirmed_static_tail = None;
        self.first_unanswered_input_tx_us = None;
        self.watchdog.arm((self.clock)());
        self.tool_rx.clear();
        self.audio_ctrl_rx = None;
        self.tool_rx_overflow_dropped = 0;
        self.audio_rx.clear();
        self.clear_pending_critical_controls();
        self.clear_input_backpressure();
        self.note_peer_rx(self.now_us_u64());
        self.maybe_send_controller_meta()?;
        Ok(())
    }

    /// Welcome 校验（S3）：session_id 必须回显当前会话号、auth_status
    /// 必须为 Ok；若收到 `Rejected` + `BUSY_CONTROLLED`，标记 `handshake_busy_controlled`
    /// 并返回带 `HostBusyControlled` 的错误以终止重连退避。T17 重连路径共用（重建后回显新号）。
    pub(super) fn validate_welcome(&mut self, welcome: &proto::Welcome) -> Result<SessionParams> {
        // S3：session_id 不回显即断。
        if welcome.session_id != self.session_id_current {
            return Err(Error::Protocol {
                offset: 0,
                msg: format!(
                    "welcome session_id {} does not echo local {} (refusing)",
                    welcome.session_id, self.session_id_current
                ),
            });
        }
        if welcome.auth_status == AuthStatus::Rejected && welcome.host_flags.busy_controlled() {
            self.handshake_busy_controlled = true;
            return Err(Error::Protocol {
                offset: 0,
                msg: "HostBusyControlled: host already has an active controller".into(),
            });
        }
        // S3：auth_status ≠ 0 即断（本卡只认通过；挑战路径是 T19）。
        if welcome.auth_status != AuthStatus::Ok {
            return Err(Error::Protocol {
                offset: 0,
                msg: format!(
                    "welcome auth_status {:?} != Ok (this round only accepts Ok; \
                     challenge/denial is T19)",
                    welcome.auth_status
                ),
            });
        }
        Ok(welcome.granted)
    }

    /// 以裁定参数建 ControllerPipeline：重建工厂优先（T17 脚本化路径）；
    /// 否则注入后端 → auto 工厂选择（与首次握手同一构造路径）。
    /// 不做 set_clock / 赋值（调用方负责）。
    pub(super) fn build_controller_pipeline(
        &mut self,
        granted: SessionParams,
    ) -> Result<ControllerPipeline> {
        // T18：带裁定参数的工厂最优先（CLI 的 fake/real 严格选择）。
        let pcfg = {
            let mut c = self.cfg.pipeline.clone();
            c.resolution = rc_types::Resolution::new(granted.width, granted.height);
            c.fps = granted.fps;
            c.bitrate_bps = granted.bitrate_bps;
            c.validate()?;
            c
        };
        if let Some(f) = self.pipeline_factory_for.as_mut() {
            return f(&pcfg);
        }
        if let Some(f) = self.pipeline_factory.as_mut() {
            return f();
        }
        // 以裁定值覆盖模板的 pcfg 已在上方算好（requested 不生效，S3）。
        let (decoder, renderer) = match self.backends.take() {
            Some(b) => b,
            None => (
                rc_pipeline::select_decoder(&pcfg)?,
                rc_pipeline::select_renderer(&pcfg)?,
            ),
        };
        ControllerPipeline::with_backends(pcfg, decoder, renderer)
    }

    /// 握手失败的收尾：清空鉴权子态、关闭连接并返回原错误。
    fn handshake_fail(&mut self, e: Error) -> Error {
        self.auth_phase = AuthPhase::Idle;
        self.tool_rx.clear();
        self.audio_ctrl_rx = None;
        self.audio_rx.clear();
        self.clear_pending_critical_controls();
        self.clear_input_backpressure();
        self.clear_peer_liveness();
        if self.state != SessionState::Closed {
            self.state = SessionState::Closed;
            let msg = if self.handshake_busy_controlled {
                format!("HostBusyControlled: {e}")
            } else {
                format!("handshake failed: {e}")
            };
            self.closed_reason = Some(StopReason::Disconnected(msg));
            self.transport = None;
        }
        e
    }
}
