use std::sync::Arc;
use std::time::{Duration, Instant};

use rc_net::quic::QuicEndpoint;
use rc_net::NetEvent;
use rc_pipeline::ControllerPipeline;
use rc_types::{Error, Result};

use super::control::ignore_tag_client;
use super::{
    AuthPhase, ClientRunSummary, ClientSession, ConnectFactory, ControllerFactoryFor,
    ReconnectOutcome, ReconnectPhase,
};
use crate::auth::{ClientAuthAction, ClientAuthenticator};
use crate::proto::{self, AuthStatus, ByeReason, ControlMessage, Hello, IdrReason};
use crate::reconnect::{Backoff, ReconnectConfig, ReconnectStats};
use crate::watchdog::DeliveryTracker;
use crate::{SessionState, StopReason};

/// run 循环的常规 poll 预算（坑 2：网络等待不饿死管线）。
const RUN_POLL_BUDGET: Duration = Duration::from_millis(1);
/// run 循环空闲拍放宽的 poll 预算（N4：client 无 wait_event，靠 poll
/// 预算承担等待）。
const RUN_IDLE_POLL_BUDGET: Duration = Duration::from_millis(10);
/// run 循环在 Reconnecting 退避等待时的最大睡眠粒度（等待 Welcome 或
/// 下一尝试点；驱动器的合法时钟源，坑 5 同源豁免）。
const RUN_RECONNECT_SLEEP: Duration = Duration::from_millis(20);
/// 停机排空：poll 分片与轮数上限（100 × 5ms = 500ms，S6）。
const DRAIN_POLL_SLICE: Duration = Duration::from_millis(5);
const DRAIN_ROUNDS: u32 = 100;
/// Reconnecting 期 poll 等待重连裁定（Welcome）的分片（防驱动循环自旋；
/// mock transport 忽略超时不受影响）。
const RECONNECT_POLL_SLICE: Duration = Duration::from_millis(5);
/// `ReconnectPhase::AwaitingVerdict` 应用层裁定等待超时上限（10s，对齐 `DEFAULT_RESUME_TTL`；#46 #7）。
const RECONNECT_VERDICT_TIMEOUT_US: u64 = 10_000_000;

impl ClientSession {
    // ─────────────────────────────────────────────────────────────
    // T17：断线重连（Reconnecting / 指数退避 / 强制 IDR / 饱和刷新重建）
    // ─────────────────────────────────────────────────────────────

    /// T17：设置断线重连配置（驱动开始前调用；默认 [`ReconnectConfig::default`]）。
    ///
    /// 返回 Err = 退避参数非法（与 [`Backoff::new`] 同一校验），此时**保持
    /// 原配置不变**——非法配置不得半生效。
    pub fn set_reconnect(&mut self, cfg: ReconnectConfig) -> Result<()> {
        self.backoff = Backoff::new(
            cfg.backoff_initial,
            cfg.backoff_max,
            cfg.backoff_max_attempts,
        )?
        .with_jitter_seed(cfg.backoff_jitter_seed);
        self.reconnect = cfg;
        Ok(())
    }

    /// 当前断线重连配置。
    pub fn reconnect_config(&self) -> &ReconnectConfig {
        &self.reconnect
    }

    /// 断线/重连统计（报告与测试的观测点）。
    pub fn reconnect_stats(&self) -> ReconnectStats {
        self.rstats
    }

    /// 管线代数：每建一次管线 +1（窗口内 resume 不变；「管线不拆」的
    /// 可观测判据）。
    pub fn pipeline_generation(&self) -> u32 {
        self.pipeline_generation
    }

    /// T17：管线重建工厂（resume 被拒 / Bye(Refresh) 时调用）。不注入则与
    /// 首次握手同一构造路径（select_* auto 后端）；testkit 注入脚本化
    /// 工厂做确定性离线测试。
    pub fn set_pipeline_factory(
        &mut self,
        f: Box<dyn FnMut() -> Result<ControllerPipeline> + Send>,
    ) {
        self.pipeline_factory = Some(f);
    }

    /// T18 增补：带裁定参数的管线工厂——闭包收到按 Welcome 裁定值
    /// （resolution/fps/bitrate 已覆盖）构造好的 [`rc_pipeline::PipelineConfig`]。
    /// CLI 的 fake / real 后端选择需要按**实际裁定参数**建管线；设置后
    /// 优先于 [`Self::set_pipeline_factory`] 与 auto 选择路径。
    pub fn set_pipeline_factory_for(&mut self, f: ControllerFactoryFor) {
        self.pipeline_factory_for = Some(f);
    }

    /// T17 测试接缝：connect 工厂——重连（含首次 connect）的连接来源。
    /// 不注入则真网络路径：留存的 QuicEndpoint::connect（坑 7：重连必须
    /// 复用同一端点）。MockTransport 模式没有端点，注入工厂返回脚本化
    /// transport（成功预置 Welcome / 失败模拟不可达）。
    pub fn set_connect_factory(&mut self, f: ConnectFactory) {
        self.connect_factory = Some(f);
    }

    /// T17：留存的 QUIC 端点（真网络构造才有）。重连复用同一端点（R3）；
    /// rebind 路径迁移（N9）也经它执行。
    pub fn endpoint(&self) -> Option<&QuicEndpoint> {
        self.retained_endpoint.as_ref()
    }

    /// 重连成功到首个 IDR 帧上屏的毫秒数（未发生 resume 或未测得为 None）。
    pub fn reconnect_recovery_ms(&self) -> Option<u64> {
        self.recovery_ms
    }

    /// T17：断开处置。保留 ControllerPipeline、session_id 与 QuicEndpoint
    ///（重连复用**同一 endpoint**：建连时留存的 peer_addr / 证书 /
    /// server_name 直接再用；endpoint 被 drop 则一切重来，坑 7）。进入
    /// Reconnecting，看门狗（T16）与探测（T15）、输入泵暂停（R8：tick /
    /// pump_probes 均要求 Streaming，天然状态门禁）。
    ///
    /// `tick` 收到 `NetEvent::Disconnected` 时内联调用；测试/驱动也可
    /// 显式调用（Box 走的传输被 drop 即触发对端的真实 close）。
    pub fn on_disconnected(&mut self, now_us: u64) {
        if self.state != SessionState::Streaming {
            return; // 幂等：重复 Disconnected 不重置退避
        }
        self.rstats.disconnects += 1;
        self.transport = None; // 死连接即弃；重连开新连接
        self.last_net_stats_at = None;
        self.auth_phase = AuthPhase::Idle;
        self.tool_rx.clear();
        self.audio_ctrl_rx = None;
        self.audio_rx.clear();
        self.last_sent_target_window = 0;
        self.clear_pending_critical_controls();
        self.clear_input_backpressure();
        self.clear_peer_liveness();
        self.state = SessionState::Reconnecting;
        self.refresh_pending = false;
        self.reconnect_phase = ReconnectPhase::ResumePending;
        self.verdict_sent_at_us = None;
        // 首次尝试时刻 = 断开时刻 + initial（退避序列 0.5/1.5/3.5/7.5/15.5s；生产配置 ±20% 抖动打散惊群）。
        self.next_attempt_at_us =
            now_us.saturating_add(self.backoff.delay_before_with_jitter(1).as_micros() as u64);
    }

    /// T17：重连驱动拍（时间注入；到点判定全凭 `now_us`，不读墙钟，R3）。
    ///
    /// 顺序：① 已有在途连接 → poll 等裁定（Welcome bit0 → Resumed /
    /// 降级；bit1 校验）；② 无连接且到点 → connect（工厂或留存端点）→
    /// 发 ReconnectRequest{sid=旧, resume=1}（或刷新路径的全新 Hello）→
    /// [`ReconnectOutcome::Connecting`]；③ 未到点 → [`ReconnectOutcome::Waiting`]。
    /// connect / 握手失败 → [`Backoff::on_failure`] 退避再试；次数用尽 →
    /// [`ReconnectOutcome::GaveUp`]（会话按红线停机）。
    pub fn tick_reconnect(&mut self, now_us: u64) -> Result<ReconnectOutcome> {
        match self.state {
            SessionState::Reconnecting => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "tick_reconnect requires Reconnecting state, got {other:?}"
                )))
            }
        }
        // ① 在途连接：poll 等裁定（Welcome）或断开。修复卡 B-1：poll
        // 错误不再 `?` 裸上抛（绕过 S6/S8「先完整停机再返回 Err」）——
        // 按红线完整停机后才返回。
        if self.transport.is_some() {
            let events = match self
                .transport
                .as_mut()
                .expect("上面判过 Some")
                .poll(RECONNECT_POLL_SLICE)
            {
                Ok(events) => events,
                Err(e) => {
                    let stop = StopReason::Disconnected(format!(
                        "transport poll failed while reconnecting: {e}"
                    ));
                    self.stop_with(stop, None);
                    return Err(e);
                }
            };
            let mut ev_iter = events.into_iter();
            while let Some(ev) = ev_iter.next() {
                match ev {
                    NetEvent::Reliable(msg) => {
                        if let Some(outcome) = self.on_reconnect_message(&msg, now_us)? {
                            if matches!(
                                outcome,
                                ReconnectOutcome::Resumed | ReconnectOutcome::Rebuilt
                            ) {
                                self.drain_post_welcome_events(ev_iter)?;
                            }
                            return Ok(outcome);
                        }
                        // 其余消息：忽略（等 Welcome），继续 poll 本批。
                    }
                    // 路径迁移不算断线（R5）。
                    NetEvent::PathChanged => {
                        self.rstats.path_changes += 1;
                    }
                    // 连接又断：按一次失败退避（阶段回到 Pending，清鉴权子态）。
                    NetEvent::Disconnected { .. } => {
                        self.transport = None;
                        self.auth_phase = AuthPhase::Idle;
                        self.verdict_sent_at_us = None;
                        self.reconnect_phase = if self.refresh_pending {
                            ReconnectPhase::FreshPending
                        } else {
                            ReconnectPhase::ResumePending
                        };
                        return Ok(self.on_attempt_failure(now_us));
                    }
                    // client 不收媒体/输入（方向错误，S4）：丢弃计数。
                    NetEvent::Datagram(_) | NetEvent::ReliableUrgent(_) => {
                        self.early_events_dropped += 1;
                    }
                    NetEvent::Connected => {}
                }
            }
            // #46 #7：重连发出 ReconnectRequest 等 Welcome 裁定期间复核应用层超时
            //（避免 QUIC 1s keep-alive 持续续命导致永久卡在 AwaitingVerdict）。
            if self.reconnect_phase == ReconnectPhase::AwaitingVerdict {
                if let Some(sent_at) = self.verdict_sent_at_us {
                    if now_us < sent_at {
                        // M7：时钟回跳重锚守卫（兼容未注入 64 位单调钟的旧调用方）。
                        self.verdict_sent_at_us = Some(now_us);
                    } else {
                        let verdict_timeout_us = self
                            .cfg
                            .auth
                            .auth_timeout_us
                            .min(RECONNECT_VERDICT_TIMEOUT_US);
                        if now_us.saturating_sub(sent_at) >= verdict_timeout_us {
                            self.transport = None;
                            self.auth_phase = AuthPhase::Idle;
                            self.verdict_sent_at_us = None;
                            self.reconnect_phase = ReconnectPhase::ResumePending;
                            return Ok(self.on_attempt_failure(now_us));
                        }
                    }
                }
            }
            // A7：重连全新握手鉴权期间每拍复核超时（注入时钟口径）。
            if let AuthPhase::Authenticating(ref mut auth) = self.auth_phase {
                if auth.poll_timeout(now_us) {
                    let timeout = Duration::from_micros(self.cfg.auth.auth_timeout_us);
                    eprintln!(
                        "[rc-session/auth] client authentication timed out during reconnect after {timeout:?}"
                    );
                    self.auth_phase = AuthPhase::Idle;
                    self.stop_with(
                        StopReason::Disconnected(format!(
                            "auth timed out while reconnecting after {timeout:?}"
                        )),
                        None,
                    );
                    return Err(Error::Timeout(timeout));
                }
            }
            // 本批无裁定：继续等（驱动循环靠 poll 分片防自旋）。
            return Ok(ReconnectOutcome::Waiting {
                next_attempt_in_ms: 0,
            });
        }
        // ② 无连接且到点 → 发起一次 connect。
        if now_us >= self.next_attempt_at_us {
            self.rstats.reconnect_attempts += 1;
            // connect 与首条消息的发送都算「一次尝试」：连接刚建好就死
            //（如对端半接受被丢）按失败退避重试，不向驱动器上抛——重连
            // 状态机的自愈轮次（默认 5 次）就是为这种瞬态准备的。
            let attempt = self.open_connection().and_then(|t| {
                self.transport = Some(t);
                self.last_net_stats_at = None;
                match self.reconnect_phase {
                    ReconnectPhase::FreshPending => self.send_fresh_hello(now_us),
                    _ => self.send_reconnect_request(),
                }
            });
            match attempt {
                Ok(()) => {
                    self.reconnect_phase = match self.reconnect_phase {
                        ReconnectPhase::FreshPending => {
                            self.verdict_sent_at_us = None;
                            ReconnectPhase::AwaitingFresh
                        }
                        _ => {
                            self.verdict_sent_at_us = Some(now_us);
                            ReconnectPhase::AwaitingVerdict
                        }
                    };
                    return Ok(ReconnectOutcome::Connecting);
                }
                Err(_) => {
                    self.transport = None;
                    self.auth_phase = AuthPhase::Idle;
                    self.verdict_sent_at_us = None;
                    return Ok(self.on_attempt_failure(now_us));
                }
            }
        }
        // ③ 未到点：退避等待。
        let next_in_ms = self
            .next_attempt_at_us
            .saturating_sub(now_us)
            .saturating_div(1_000);
        Ok(ReconnectOutcome::Waiting {
            next_attempt_in_ms: next_in_ms,
        })
    }

    /// T17：收到 Bye{reason=Refresh}（Streaming 态，由 `tick` 的事件分发
    /// 内联调用）。**零退避**立即全新重连（host 在线等着，退避只会白等）：
    /// 换新 session_id、下一拍 connect 后发全新 Hello、经工厂重建管线；
    /// 后续 Welcome 必须带 bit1=1（`on_reconnect_message` 校验之），据此
    /// 清零 T15 时钟偏移估计、重置本地会话钟纪元（驱动器负责把注入钟
    /// 归零——会话侧清的是纪元相关的估计与状态）。
    pub fn on_bye_refresh(&mut self, now_us: u64) -> Result<()> {
        // `now_us` 保留在签名里（任务卡契约）：零退避的到点锚定刻意用 0
        //（见下方注释），不消费本参数。
        let _ = now_us;
        match self.state {
            SessionState::Streaming => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "on_bye_refresh requires Streaming state, got {other:?}"
                )))
            }
        }
        self.rstats.refreshes += 1;
        // 旧管线收口：对端已按红线拆除（先发 Bye 再拆），无在途帧可等，
        // 直接 finish + shutdown 保持账目闭合；引用保留至工厂重建覆盖。
        if let Some(p) = self.pipeline.as_mut() {
            p.finish_in_flight();
            p.shutdown();
        }
        self.transport = None; // host 已关：丢弃残余连接
        self.last_net_stats_at = None;
        self.auth_phase = AuthPhase::Idle;
        self.tool_rx.clear();
        self.audio_ctrl_rx = None;
        self.audio_rx.clear();
        self.clear_window_streams();
        self.last_sent_target_window = 0;
        self.clear_pending_critical_controls();
        self.clear_input_backpressure();
        self.clear_peer_liveness();
        self.session_id_current = self.session_id_current.wrapping_add(1);
        self.refresh_pending = true;
        self.reconnect_phase = ReconnectPhase::FreshPending;
        self.verdict_sent_at_us = None;
        self.backoff.reset();
        // 零退避不能写 `now_us`：驱动器紧接着会把注入钟归零（刷新语义），
        // 新纪元读数（≈0）会比旧纪元锚定的到点时刻小，零退避反而变成
        // 「等时钟爬回旧值」的 70 分钟级延迟。0 在任何纪元读数下都立即
        // 到点。
        self.next_attempt_at_us = 0;
        self.state = SessionState::Reconnecting;
        Ok(())
    }

    /// Reconnecting 期一条可靠消息的裁定。返回 Some(outcome) 表示重连
    /// 状态机有了终局/迁移（Resumed / Rebuilt / Waiting）；None = 非裁定
    /// 消息（忽略，继续等）。
    fn on_reconnect_message(
        &mut self,
        msg: &[u8],
        now_us: u64,
    ) -> Result<Option<ReconnectOutcome>> {
        let decoded = match ControlMessage::decode(msg) {
            Ok(d) => d,
            // 脏消息：与 Streaming 期同一纪律（S8 宁拒收）——停机后上抛。
            Err(e) => {
                let stop =
                    StopReason::Disconnected(format!("dirty message while reconnecting: {e}"));
                self.stop_with(stop, None);
                return Err(e);
            }
        };
        match (decoded, self.reconnect_phase) {
            (ControlMessage::Welcome(w), ReconnectPhase::AwaitingVerdict) => {
                self.verdict_sent_at_us = None;
                // 修复卡 B-1：Welcome 校验失败（对端可触发——session_id 不
                // 回显 / auth 拒绝 / HostBusyControlled）不再 `?` 裸上抛——先按红线完整停机
                //（S6/S8）再返回 Err，不得把会话晾在 Reconnecting。
                if let Err(e) = self.validate_welcome(&w) {
                    let stop = if self.handshake_busy_controlled {
                        StopReason::Disconnected(format!("HostBusyControlled: {e}"))
                    } else {
                        StopReason::Disconnected(format!(
                            "welcome rejected while reconnecting: {e}"
                        ))
                    };
                    self.stop_with(stop, None);
                    return Err(e);
                }
                if w.host_flags.resume_accepted() {
                    self.peer_supports_pixel_scroll = w.host_flags.supports_pixel_scroll();
                    self.peer_supports_controller_meta = w.host_flags.supports_controller_meta();
                    // resume 命中：管线复用（FrameSeq 延续），先重置 IdrController 与旧待发槽，
                    // 再尝试发 IdrRequest{ReconnectRecovery}；遇 WouldBlock 落入 pending_idr_request
                    // 由下拍 tick 优先补发，严禁误杀会话（Blocker-3）。
                    self.clear_pending_critical_controls();
                    self.clear_input_backpressure();
                    self.reset_idr_controller();
                    match self.send_idr_request(IdrReason::ReconnectRecovery) {
                        Ok(()) => {}
                        Err(e) if e.is_would_block() => {
                            self.pending_idr_request = Some(IdrReason::ReconnectRecovery);
                        }
                        Err(e) => {
                            let stop = StopReason::Disconnected(format!(
                                "send IdrRequest after resume failed: {e}"
                            ));
                            self.stop_with(stop, None);
                            return Err(e);
                        }
                    }
                    let media_now = if self.clock64.is_some() {
                        (self.clock)()
                    } else {
                        u32::try_from(now_us).unwrap_or(u32::MAX)
                    };
                    self.confirmed_static_tail = None;
                    self.first_unanswered_input_tx_us = None;
                    self.watchdog.arm(media_now);
                    self.state = SessionState::Streaming;
                    self.reconnect_phase = ReconnectPhase::Idle;
                    self.backoff.reset();
                    self.bw_probe_started = false;
                    self.rstats.resumes += 1;
                    // 修复卡 B-2：断线期间的关键批在途回执表清空——旧连接
                    // 的 InputAck 随连接消亡永远不会来，残留只会在序号错位
                    //（如断线前有批未被 host 收到）时把回执错配到断线前的
                    // 发送时刻，产出跨断线的伪单向延迟样本。
                    // key_batch_seq_next 对齐策略：host 命中 resume 复用会话、
                    // key_batches_total **延续**计数（host_session.rs 的
                    // handle_reconnect 不复位），client 同样延续计数。
                    self.pending_input_acks.clear();
                    // T18：恢复计时起点——首个完整到达的 IDR 帧结出
                    // recovery_ms（上面强制的 IdrRequest 的响应；与 tracker 同属 32 位媒体钟域）。
                    self.recovery_pending_since_us = Some(u64::from(media_now));
                    // H6：resume 恢复重置剪贴板纪元态（避免复用断线前的基线与回声状态）。
                    self.reset_clipboard_epoch();
                    self.tool_rx.clear();
                    self.audio_ctrl_rx = None;
                    self.audio_rx.clear();
                    self.last_sent_target_window = 0;
                    self.on_window_streams_resumed(media_now);
                    self.note_peer_rx(now_us);
                    if let Err(e) = self.maybe_send_controller_meta() {
                        let stop = StopReason::Disconnected(format!(
                            "send ControllerMeta after resume failed: {e}"
                        ));
                        self.stop_with(stop, None);
                        return Err(e);
                    }
                    Ok(Some(ReconnectOutcome::Resumed))
                } else {
                    // bit0=0 → 同连接降级：换新 session_id 补发全新 Hello
                    //（T19 A2：构造全新 ClientAuthenticator 走全新挑战应答；
                    // 管线重建等终局 Welcome{Ok}，届时首帧天然 IDR）。
                    self.session_id_current = self.session_id_current.wrapping_add(1);
                    // 修复卡 B-1：降级 Hello 发送失败不再裸上抛——完整停机
                    // 后返回 Err（sid 已自增无所谓：会话按红线终结）。
                    if let Err(e) = self.send_fresh_hello(now_us) {
                        let stop = StopReason::Disconnected(format!(
                            "send fresh Hello after resume rejected failed: {e}"
                        ));
                        self.stop_with(stop, None);
                        return Err(e);
                    }
                    self.reconnect_phase = ReconnectPhase::AwaitingFresh;
                    Ok(Some(ReconnectOutcome::Waiting {
                        next_attempt_in_ms: 0,
                    }))
                }
            }
            (ControlMessage::Welcome(w), ReconnectPhase::AwaitingFresh) => {
                // T19：session_id 回显校验（S3）+ ClientAuthenticator 状态机裁定。
                if w.session_id != self.session_id_current {
                    let e = Error::Protocol {
                        offset: 0,
                        msg: format!(
                            "welcome session_id {} does not echo local {} (refusing)",
                            w.session_id, self.session_id_current
                        ),
                    };
                    let stop =
                        StopReason::Disconnected(format!("welcome rejected while rebuilding: {e}"));
                    self.stop_with(stop, None);
                    return Err(e);
                }
                let action = match &mut self.auth_phase {
                    AuthPhase::Authenticating(auth) => auth.on_welcome(&w),
                    AuthPhase::Idle => ClientAuthAction::Failed(
                        "protocol violation: received Welcome without active auth state".into(),
                    ),
                };
                match action {
                    ClientAuthAction::Waiting => {
                        // 过程 Welcome{ChallengeRequired}：显式忽略 granted（坑 5），
                        // 不建管线（A6），返回 Ok(None) 以继续消费同批后续 AuthChallenge。
                        Ok(None)
                    }
                    ClientAuthAction::Failed(reason) => {
                        eprintln!(
                            "[rc-session/auth] client authentication failed during reconnect: {reason}"
                        );
                        if w.auth_status == AuthStatus::Rejected && w.host_flags.busy_controlled() {
                            self.handshake_busy_controlled = true;
                        }
                        let e = Error::Protocol {
                            offset: 0,
                            msg: reason,
                        };
                        let stop = if self.handshake_busy_controlled {
                            StopReason::Disconnected(format!("HostBusyControlled: {e}"))
                        } else {
                            StopReason::Disconnected(format!("auth failed while rebuilding: {e}"))
                        };
                        self.stop_with(stop, None);
                        Err(e)
                    }
                    ClientAuthAction::Respond(_) | ClientAuthAction::RespondOwner(_) => {
                        let e = Error::Protocol {
                            offset: 0,
                            msg: "unexpected Respond action from on_welcome".into(),
                        };
                        let stop = StopReason::Disconnected(format!("{e}"));
                        self.stop_with(stop, None);
                        Err(e)
                    }
                    ClientAuthAction::Done => {
                        self.auth_phase = AuthPhase::Idle;
                        let granted = w.granted;
                        if self.refresh_pending && !w.host_flags.clock_epoch_reset() {
                            let e = Error::Protocol {
                                offset: 0,
                                msg:
                                    "refresh rebuild requires Welcome host_flags bit1 (clock epoch \
                                      reset) to be set, refusing to mix epochs"
                                        .into(),
                            };
                            let stop = StopReason::Disconnected(format!("{e}"));
                            self.stop_with(stop, None);
                            return Err(e);
                        }
                        // 全新重建：经工厂建管线（FrameSeq / 双端时钟归零由新会话
                        // 语义保证——驱动器随后把注入钟归零），纪元相关的估计全部
                        // 清零重建（坑 10：两段不可混进同一分位数）。
                        // 修复卡 B-1：管线构建失败不再裸上抛——完整停机后返回 Err。
                        let mut pipeline = match self.build_controller_pipeline(granted) {
                            Ok(p) => p,
                            Err(e) => {
                                let stop = StopReason::Disconnected(format!(
                                    "rebuild controller pipeline failed: {e}"
                                ));
                                self.stop_with(stop, None);
                                return Err(e);
                            }
                        };
                        pipeline.set_clock(Arc::clone(&self.clock));
                        pipeline.set_recoverable_decode_errors(self.recoverable_decode_errors);
                        // H4：替换管线前累加旧管线的无界上屏帧数。
                        if let Some(old_p) = self.pipeline.as_ref() {
                            self.prev_pipelines_displayed = self
                                .prev_pipelines_displayed
                                .saturating_add(old_p.displayed());
                        }
                        self.pipeline = Some(pipeline);
                        self.negotiated = Some(granted);
                        self.peer_supports_pixel_scroll = w.host_flags.supports_pixel_scroll();
                        self.peer_supports_controller_meta =
                            w.host_flags.supports_controller_meta();
                        self.state = SessionState::Streaming;
                        self.reconnect_phase = ReconnectPhase::Idle;
                        self.pipeline_generation += 1;
                        self.last_displayed = 0; // 新管线从 0 计
                        self.probe = crate::probe::ProbeEngine::new(); // 偏移估计清零
                        self.bw = crate::probe::BwEstimator::new();
                        self.bw_probe_started = false;
                        self.manual_bitrate_cap = None;
                        self.tracker = DeliveryTracker::with_max_partials(
                            crate::watchdog::desktop_tracker_max_partials_for_fps(granted.fps),
                        ); // FrameSeq 重启，旧水位作废
                        self.reset_idr_controller();
                        let media_now = if self.clock64.is_some() {
                            (self.clock)()
                        } else {
                            u32::try_from(now_us).unwrap_or(u32::MAX)
                        };
                        self.confirmed_static_tail = None;
                        self.first_unanswered_input_tx_us = None;
                        self.watchdog.arm(media_now);
                        self.refresh_pending = false;
                        self.backoff.reset();
                        self.rstats.rebuilds += 1;
                        // 修复卡 B-2：全新会话的关键批记账归零——在途回执表清空
                        // + 序号重计（下一批 = 1）。对齐策略：host 侧全新会话把
                        // key_batches_total 复位 0（发现 8 已落地，host_session.rs
                        // 与 client_rebuild_resets_key_batch_accounting /
                        // key_batch_counter_reset_on_fresh_session_only 两侧测试
                        // 互证），client 从 1 重新计数，两侧序号对齐；旧表跨会话
                        // 无效（seq 空间已重启，残留只会错配出伪样本）。
                        self.pending_input_acks.clear();
                        self.key_batch_seq_next = 0;
                        // H6：全新重建重置剪贴板纪元态（时钟归零后不卡死节流窗口）。
                        self.reset_clipboard_epoch();
                        self.tool_rx.clear();
                        self.audio_ctrl_rx = None;
                        self.tool_rx_overflow_dropped = 0;
                        self.audio_rx.clear();
                        self.clear_window_streams();
                        self.last_sent_target_window = 0;
                        self.clear_pending_critical_controls();
                        self.clear_input_backpressure();
                        self.net_stats_cache = rc_net::NetStats::default();
                        self.last_net_stats_at = None;
                        self.note_peer_rx(now_us);
                        if let Err(e) = self.maybe_send_controller_meta() {
                            let stop = StopReason::Disconnected(format!(
                                "send ControllerMeta after rebuild failed: {e}"
                            ));
                            self.stop_with(stop, None);
                            return Err(e);
                        }
                        Ok(Some(ReconnectOutcome::Rebuilt))
                    }
                }
            }
            (ControlMessage::AuthChallenge(ch), ReconnectPhase::AwaitingFresh) => {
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
                        if let Err(e) = crate::send_reliable_retry_no_poll(
                            self.transport
                                .as_mut()
                                .expect("Reconnecting 期发送前必有连接")
                                .as_mut(),
                            &buf,
                            crate::HANDSHAKE_RELIABLE_RETRY_WAIT,
                        ) {
                            let stop = StopReason::Disconnected(format!(
                                "send AuthResponse while rebuilding failed: {e}"
                            ));
                            self.stop_with(stop, None);
                            return Err(e);
                        }
                        Ok(None)
                    }
                    ClientAuthAction::RespondOwner(signature) => {
                        let mut buf = Vec::new();
                        ControlMessage::OwnerAuthResponse { signature }.encode(&mut buf);
                        if let Err(e) = crate::send_reliable_retry_no_poll(
                            self.transport
                                .as_mut()
                                .expect("Reconnecting 期发送前必有连接")
                                .as_mut(),
                            &buf,
                            crate::HANDSHAKE_RELIABLE_RETRY_WAIT,
                        ) {
                            let stop = StopReason::Disconnected(format!(
                                "send OwnerAuthResponse while rebuilding failed: {e}"
                            ));
                            self.stop_with(stop, None);
                            return Err(e);
                        }
                        Ok(None)
                    }
                    ClientAuthAction::Failed(reason) => {
                        eprintln!(
                            "[rc-session/auth] client authentication failed during reconnect: {reason}"
                        );
                        let e = Error::Protocol {
                            offset: 0,
                            msg: reason,
                        };
                        let stop = StopReason::Disconnected(format!(
                            "auth challenge failed while rebuilding: {e}"
                        ));
                        self.stop_with(stop, None);
                        Err(e)
                    }
                    ClientAuthAction::Done | ClientAuthAction::Waiting => {
                        let e = Error::Protocol {
                            offset: 0,
                            msg: "unexpected action from on_challenge".into(),
                        };
                        let stop = StopReason::Disconnected(format!("{e}"));
                        self.stop_with(stop, None);
                        Err(e)
                    }
                }
            }
            (ControlMessage::Bye { reason }, _) if reason != ByeReason::Refresh => {
                // 重连等待期对端要求关闭（如 Normal 或 macOS 会话切换 SessionSwitching）：如实停机。
                let stop = StopReason::ByeReceived(reason);
                self.stop_with(stop, None);
                Ok(Some(ReconnectOutcome::GaveUp))
            }
            (other, _) => {
                self.log_ignore_once(ignore_tag_client(&other));
                Ok(None)
            }
        }
    }

    /// 一次 connect 失败的退避处理（返回该拍的驱动结果）。
    fn on_attempt_failure(&mut self, now_us: u64) -> ReconnectOutcome {
        match self.backoff.on_failure() {
            Some(delay) => {
                self.next_attempt_at_us = now_us + delay.as_micros() as u64;
                ReconnectOutcome::Waiting {
                    next_attempt_in_ms: delay.as_millis() as u64,
                }
            }
            None => {
                // 次数用尽：按红线停机（rc-cli 按退出码处理，属 T18）。
                let stop = StopReason::Disconnected(format!(
                    "reconnect attempts exhausted after {} (backoff gave up)",
                    self.backoff.attempts_used()
                ));
                self.stop_with(stop, None);
                ReconnectOutcome::GaveUp
            }
        }
    }

    /// 发送 ReconnectRequest{当前会话号, resume=1}（reliable 流）。
    fn send_reconnect_request(&mut self) -> Result<()> {
        self.handshake_busy_controlled = false;
        let msg = ControlMessage::ReconnectRequest {
            session_id: self.session_id_current,
            resume: true,
        };
        let mut buf = Vec::new();
        msg.encode(&mut buf);
        crate::send_reliable_retry_no_poll(
            self.transport
                .as_mut()
                .expect("Reconnecting 期发送前必有连接")
                .as_mut(),
            &buf,
            crate::HANDSHAKE_RELIABLE_RETRY_WAIT,
        )?;
        Ok(())
    }

    /// 发送全新 Hello（当前会话号——重建路径已先自增；reliable 流）。
    ///
    /// T19（A1/A2）：构造全新 [`ClientAuthenticator`]，鉴权位来自 `hello_auth()`
    /// （密码绝不进 Hello），并记录 `on_hello_sent(now_us)` 启动超时窗口。
    fn send_fresh_hello(&mut self, now_us: u64) -> Result<()> {
        self.handshake_busy_controlled = false;
        let mut auth =
            ClientAuthenticator::with_session_id(self.cfg.auth.clone(), self.session_id_current);
        let (auth_method, auth_payload) = auth.hello_auth();
        let hello = ControlMessage::Hello(Hello {
            version: proto::PROTOCOL_VERSION,
            session_id: self.session_id_current,
            requested: self.cfg.requested,
            auth_method,
            auth_payload,
        });
        let mut buf = Vec::new();
        hello.encode(&mut buf);
        crate::send_reliable_retry_no_poll(
            self.transport
                .as_mut()
                .expect("Reconnecting 期发送前必有连接")
                .as_mut(),
            &buf,
            crate::HANDSHAKE_RELIABLE_RETRY_WAIT,
        )?;
        auth.on_hello_sent(now_us);
        self.auth_phase = AuthPhase::Authenticating(auth);
        Ok(())
    }

    /// S6 停机序列（幂等）：发 Bye → 停 pump（无独立线程）→ 收/推数据报
    /// 到静默或 500ms 上限 → `finish_in_flight()` → `shutdown()`。
    pub(super) fn stop_with(&mut self, reason: StopReason, send_bye: Option<ByeReason>) {
        if self.state == SessionState::Closed {
            return;
        }
        self.auth_phase = AuthPhase::Idle;
        self.verdict_sent_at_us = None;
        if let Some(why) = send_bye {
            if !self.bye_sent {
                let mut buf = Vec::new();
                ControlMessage::Bye { reason: why }.encode(&mut buf);
                if let Some(t) = self.transport.as_mut() {
                    if crate::send_reliable_drain_shutdown(
                        t.as_mut(),
                        &buf,
                        crate::SHUTDOWN_RELIABLE_DRAIN_WAIT,
                    )
                    .is_ok()
                    {
                        self.bye_sent = true;
                    }
                }
            }
        }
        // 继续收/推数据报到静默或 500ms 上限：给 host 的末批帧一个到达
        // 与上屏的机会（排空 host 侧排空时发出的数据报）。
        //
        // 「静默」按**链路无任何事件**判定：poll 返回了 Reliable/urgent
        // 消息（如 host 的 IdrAck/ProbePong）说明对端还在说话，立即断开
        // 会与在途消息抢线——quinn 的 send_stream 是异步刷出的，Bye 尚未
        // 上路时 Drop 的 CONNECTION_CLOSE 先到，对端就观测不到 Bye
        //（实测竞态：T16 的 IdrAck 流量放大了该窗口）。
        if let (Some(p), Some(t)) = (self.pipeline.as_mut(), self.transport.as_mut()) {
            for _ in 0..DRAIN_ROUNDS {
                let events = match t.poll(DRAIN_POLL_SLICE) {
                    Ok(ev) => ev,
                    Err(_) => break,
                };
                let mut link_active = false;
                for ev in events {
                    if let NetEvent::Datagram(data) = ev {
                        // T15（B4）：停机排空期到达的探测块与单应用窗口流数据报直接跳过，
                        // 避免塞进全屏 `ControllerPipeline` 污染全屏 trace。
                        if data.first() == Some(&proto::TYPE_BW_PROBE_DATA)
                            || rc_proto::peek_stream_id(&data)
                                .is_some_and(|sid| sid != rc_proto::DESKTOP_STREAM_ID)
                        {
                            link_active = true;
                            continue;
                        }
                        link_active = true;
                        if p.push_datagram(&data, (self.clock)()).is_err() {
                            // 脏数据报：排空期不再上抛，账目由 finish 兜底。
                            break;
                        }
                    } else {
                        // 任何控制/输入/传输事件都算链路活跃（见上）。
                        link_active = true;
                    }
                }
                if !link_active {
                    break; // 静默：poll 超时返回空
                }
            }
        }
        if let Some(p) = self.pipeline.as_mut() {
            p.finish_in_flight();
            p.shutdown();
        }
        self.tool_rx.clear();
        self.audio_ctrl_rx = None;
        self.audio_rx.clear();
        self.clear_window_streams();
        self.last_sent_target_window = 0;
        self.clear_pending_critical_controls();
        self.clear_input_backpressure();
        self.clear_peer_liveness();
        if let Some(t) = self.transport.as_ref() {
            self.net_stats_cache = t.stats();
        }
        self.last_net_stats_at = None;
        self.closed_reason = Some(reason);
        self.state = SessionState::Closed;
        self.transport = None;
    }

    /// 组装运行摘要。
    pub(super) fn summary(&self, stop_reason: StopReason) -> ClientRunSummary {
        let (displayed, unfinished) = match &self.pipeline {
            Some(p) => (
                self.prev_pipelines_displayed.saturating_add(p.displayed()),
                p.trace().summary().unfinished,
            ),
            None => (self.prev_pipelines_displayed, 0),
        };
        ClientRunSummary {
            stop_reason,
            frames_displayed: displayed,
            input_bytes_sent: self.input_bytes_total,
            idr_requests_sent: self.idr_requests_total,
            unfinished_traces: unfinished,
        }
    }

    /// 主动优雅关闭（S6 client 侧停机顺序见模块文档）。
    ///
    /// T17：Reconnecting 态也可关（上层决定放弃重连）——按红线拆除保留
    /// 中的管线后进入 Closed。
    pub fn close(&mut self, reason: ByeReason) -> Result<ClientRunSummary> {
        match self.state {
            SessionState::Closed => {
                let stop = self.closed_reason.clone().unwrap_or(StopReason::Requested);
                return Ok(self.summary(stop));
            }
            SessionState::Streaming | SessionState::Connected | SessionState::Reconnecting => {}
            SessionState::Init | SessionState::Detached => {
                return Err(Error::InvalidConfig(format!(
                    "close requires an established session, got {:?}",
                    self.state
                )))
            }
        }
        self.stop_with(StopReason::Requested, Some(reason));
        Ok(self.summary(StopReason::Requested))
    }

    /// 驱动循环：跑到 `stop()` 为真、收到 Bye 或断连。退出前若未发过
    /// Bye 则补发 Bye(Normal) 并执行停机序列。
    ///
    /// client 无 `wait_event`：空闲拍靠下一拍 poll 的（放宽）预算承担
    /// 等待（N4）。`Instant::now()` 是驱动器的合法时钟源（坑 5，模块文档）。
    ///
    /// T15：循环每拍驱动探测泵（ProbePing 心跳 + Bw 超时结算），进入循环
    /// 时发起一次带宽粗测（Welcome 之后、仅一次；协商值已先生效，探测是
    /// 覆盖）。探测钟 = 会话钟闭包 u32 零扩展（B9 同源同纪元）；**驱动循环
    /// 之外的手工循环（T18 CLI 等）必须照此每拍调用 [`Self::pump_probes`]**。
    pub fn run(&mut self, stop: &mut dyn FnMut() -> bool) -> Result<ClientRunSummary> {
        let mut last_busy = true;
        while !stop() && self.state != SessionState::Closed {
            match self.state {
                SessionState::Streaming => {
                    let now_us = self.now_us_u64();
                    self.pump_probes(now_us)?;
                    if self.state != SessionState::Streaming {
                        continue;
                    }
                    self.start_bw_probe(now_us)?;
                    let budget = if last_busy {
                        RUN_POLL_BUDGET
                    } else {
                        RUN_IDLE_POLL_BUDGET
                    };
                    let r = self.tick(budget, Instant::now())?;
                    if r.closed.is_some() {
                        break;
                    }
                    last_busy = r.busy;
                }
                // T17：重连驱动拍（时间注入；退避等待靠短睡眠防自旋——
                // 驱动器的合法时钟源，坑 5 同源豁免）。
                SessionState::Reconnecting => {
                    let outcome = self.tick_reconnect(self.now_us_u64())?;
                    if let ReconnectOutcome::Waiting { next_attempt_in_ms } = outcome {
                        let nap =
                            Duration::from_millis(next_attempt_in_ms).min(RUN_RECONNECT_SLEEP);
                        std::thread::sleep(nap);
                    }
                }
                SessionState::Init
                | SessionState::Connected
                | SessionState::Detached
                | SessionState::Closed => {
                    break; // 非驱动态（client 不进 Detached）：交给调用方
                }
            }
        }
        if self.state == SessionState::Closed {
            let stop_reason = self.closed_reason.clone().unwrap_or(StopReason::Requested);
            return Ok(self.summary(stop_reason));
        }
        self.close(ByeReason::Normal)
    }
}
