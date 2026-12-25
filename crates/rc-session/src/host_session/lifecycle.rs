//! 被控端会话生命周期：驱动循环、断线保持（Detached）、重连恢复、时钟饱和刷新与 S6 停机拆除。

use std::time::Duration;

use rc_net::{NetEvent, Transport};
use rc_pipeline::HostPipeline;
use rc_types::{Error, Result};

use crate::proto::{AuthStatus, ByeReason, ControlMessage, HostFlags, Welcome};
use crate::reconnect::{ReconnectConfig, ReconnectRequest, ReconnectStats, ResumeWindow};
use crate::{SessionState, StopReason};

use super::control::ignore_tag_host;
use super::handshake::{drain_transport_until_quiet_or_disconnected, AuthStepOutcome};
use super::stream_reconfig::stamp_and_track_datagrams;
use super::{DetachOutcome, HostRunSummary, HostSession, PipelineFactoryFor, FALLBACK_PEER_ADDR};

/// 停机排空的静默轮上限：每静默轮 `wait_event(5ms)`，100 轮 = 500ms
/// 上限（S6；产出轮不计入——采集已停，帧数有界）。
const DRAIN_QUIET_ROUNDS: u32 = 100;
/// 停机排空的总轮数硬上限：防异常后端持续产出把排空变成死循环。
const DRAIN_HARD_ROUNDS: u32 = 2_000;
/// 排空时静默轮的等待时长。
const DRAIN_WAIT: Duration = Duration::from_millis(5);

/// Detached 期 accept 的预算。
///
/// 权衡（坑 1 的精确化）：accept 是阻塞式，长超时会把窗口判定与守卫检查
/// 饿死；但 rc-net 的 accept 把「等 Incoming → 完成握手 → 接两条 reliable
/// 流」**整链路放在同一 deadline 内**——预算太短会把半接受的连接丢掉
///（quinn 直接 CONNECTION_CLOSE，client 表现为 connect 成功后写失败，
/// 实测 2ms/50ms 预算下均按概率丢连接）。2s：无连接时到点即返（窗口
/// 判定最多延迟 2s，远小于 10s TTL / 70min 守卫的粒度），有连接时剩余
/// 预算足够走完握手链（本机毫秒级）。
const DETACHED_ACCEPT_TIMEOUT: Duration = Duration::from_secs(2);
/// Detached 期读新连接首条控制消息的 poll 分片（同坑 1）。
const DETACHED_POLL_SLICE: Duration = Duration::from_millis(2);
/// Detached 期单个候选连接允许的失败 `ReconnectRequest` 次数上限（#19：第 2 次失败即踢出防枚举）。
const MAX_DETACHED_RESUME_FAILURES: u8 = 2;

impl HostSession {
    /// 主动优雅关闭（停机红线顺序见模块文档与 S6）。
    ///
    /// T17：Detached 态也可关（上层决定放弃保持窗口）——按红线拆除保留
    /// 中的管线后进入 Closed。
    pub fn close(&mut self, reason: ByeReason) -> Result<HostRunSummary> {
        match self.state {
            SessionState::Closed => {
                // 已停机（如 run 里收到 Bye 后退出）：不重复发 Bye，直接给账目。
                let stop = self.closed_reason.clone().unwrap_or(StopReason::Requested);
                return Ok(self.summary(stop));
            }
            SessionState::Streaming | SessionState::Connected | SessionState::Detached => {}
            SessionState::Init | SessionState::Reconnecting => {
                return Err(Error::InvalidConfig(format!(
                    "close requires an established session, got {:?}",
                    self.state
                )))
            }
        }
        self.stop_with(StopReason::Requested, Some(reason));
        Ok(self.summary(StopReason::Requested))
    }

    /// 驱动循环：跑到 `stop()` 为真、收到 Bye 或重连放弃。退出前若未发过
    /// Bye 则补发 Bye(Normal) 并执行停机序列。
    ///
    /// T17：Detached 态续跑 [`HostSession::tick_detached`]（短超时 accept +
    /// 窗口判定 + 守卫；媒体 tick 暂停——采集线程由容量 1 的交接通道天然
    /// 背压阻塞，坑 3），Resumed/Replaced 后自动回到 Streaming 主循环。
    ///
    /// 空闲挂起：host 用 `pipeline.wait_event(≤10ms)`（事件驱动、零自旋，
    /// 照 `run_real`）。
    pub fn run(&mut self, stop: &mut dyn FnMut() -> bool) -> Result<HostRunSummary> {
        while !stop() && self.state != SessionState::Closed {
            match self.state {
                SessionState::Streaming => {
                    let budget = if self.has_active_media() {
                        Duration::from_millis(1)
                    } else {
                        Duration::from_millis(10)
                    };
                    let r = self.tick(budget)?;
                    if r.closed.is_some() {
                        break; // Bye 已在 tick 内完成停机
                    }
                    if !r.busy && (self.pipeline_alive || self.has_active_window_streams()) {
                        // 全屏与全部窗口管线共享 `shared_wake`，任一路到帧微秒级唤醒（消除 3-8ms 轮询抖动）。
                        self.wait_media_event(Duration::from_millis(1));
                    }
                }
                // T17：断线保持窗口内的驱动拍（accept 阻塞 ≤ 短超时，不自旋）。
                SessionState::Detached => {
                    self.tick_detached(self.now_us_u64())?;
                }
                SessionState::Init
                | SessionState::Connected
                | SessionState::Reconnecting
                | SessionState::Closed => {
                    break; // 非驱动态（host 不进 Reconnecting）：交给调用方
                }
            }
        }
        if self.state == SessionState::Closed {
            let stop_reason = self.closed_reason.clone().unwrap_or(StopReason::Requested);
            return Ok(self.summary(stop_reason));
        }
        self.close(ByeReason::Normal)
    }

    // ─────────────────────────────────────────────────────────────
    // T17：断线重连（Detached / 保持窗口 / ReconnectRequest 裁定 / 饱和守卫）
    // ─────────────────────────────────────────────────────────────

    /// T17：设置断线重连配置（驱动开始前调用；默认 [`ReconnectConfig::default`]）。
    ///
    /// 返回 Err = 退避参数非法（与 [`crate::reconnect::Backoff::new`] 同一
    /// 校验），此时**保持原配置不变**——非法配置不得半生效。
    pub fn set_reconnect(&mut self, cfg: ReconnectConfig) -> Result<()> {
        // 借 Backoff 的校验器过一遍参数（host 不持 Backoff，但两侧配置
        // 同源，非法值必须在这里拦下）。
        crate::reconnect::Backoff::new(
            cfg.backoff_initial,
            cfg.backoff_max,
            cfg.backoff_max_attempts,
        )?;
        self.resume_window = ResumeWindow::new(cfg.resume_ttl);
        self.reconnect = cfg;
        Ok(())
    }

    /// T17：管线重建工厂（饱和刷新 / 全新 Hello 时调用）。不注入则按首次
    /// 握手的同一构造路径走 auto 后端（select_*，prefer_hardware=false 时
    /// 全假后端 + `pace_capture` 节流，坑 4）；testkit 注入脚本化工厂做
    /// 确定性离线测试。
    pub fn set_pipeline_factory(&mut self, f: Box<dyn FnMut() -> Result<HostPipeline> + Send>) {
        self.pipeline_factory = Some(f);
    }

    /// T18 增补：带裁定参数的管线工厂——闭包收到按 Welcome 裁定值
    /// （resolution/fps/bitrate 已覆盖）构造好的 [`rc_pipeline::PipelineConfig`]，
    /// CLI 的 fake 静止栈 / real 严格后端需要按**实际裁定参数**建管线
    /// （T17 的 [`Self::set_pipeline_factory`] 闭包看不到裁定值，只适合
    /// caps 恒等于请求值的脚本化测试）。设置后优先于 `set_pipeline_factory`
    /// 与 auto 选择路径。
    pub fn set_pipeline_factory_for(&mut self, f: PipelineFactoryFor) {
        self.pipeline_factory_for = Some(f);
    }

    /// T17：测试接缝——注入一条「新到达的连接」（仅 Detached 态有效）。
    ///
    /// 真网络模式的新连接由 [`HostSession::tick_detached`] 内部短超时
    /// accept 获得；`with_parts`（MockTransport）模式没有端点，由本方法
    /// 注入等价物，随后照常 `tick_detached` 读首条控制消息。
    pub fn offer_transport(&mut self, transport: Box<dyn Transport>) -> Result<()> {
        match self.state {
            SessionState::Detached => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "offer_transport requires Detached state, got {other:?}"
                )))
            }
        }
        self.cfg.approver.cancel();
        self.pending_auth = None;
        self.detached_candidate_deadline_us = None;
        self.detached_resume_failures = 0;
        self.peer_addr = transport.remote_addr().unwrap_or(FALLBACK_PEER_ADDR);
        self.cfg.auth.peer_rate_limit_key = None;
        self.transport = Some(transport);
        Ok(())
    }

    /// T17：传输层断开处置。进入 Detached、`ResumeWindow::detach(now_us)`、
    /// **不拆管线**。此后驱动循环只跑「短超时 accept + 窗口判定 + 守卫」，
    /// 媒体 tick 暂停——采集线程由容量 1 的交接通道天然背压阻塞
    /// （不是死锁，是省 CPU，铁律 2 同精神）。
    ///
    /// `tick` 收到 `NetEvent::Disconnected` 时内联调用；测试/驱动也可显式
    /// 调用（把 Box 走的传输 drop 掉即触发对端的真实 close）。
    pub fn on_disconnected(&mut self, now_us: u64) {
        if self.state != SessionState::Streaming {
            return; // 幂等：重复 Disconnected 不续期窗口（R1）
        }
        // 网络闪断进 Detached 时立刻释放被控端已按下的键鼠，防止重连等待期及恢复后永久卡键/卡拖拽。
        let _ = self.cfg.injector.release_all_held();
        self.cfg.approver.cancel();
        self.pending_auth = None;
        self.detached_candidate_deadline_us = None;
        self.detached_resume_failures = 0;
        self.resume_window.detach(now_us);
        self.rstats.disconnects += 1;
        self.transport = None; // 死连接即弃（Drop 关闭）；重连用新 transport
        self.clear_pending_critical_controls();
        self.tool_rx.clear();
        self.rejected_tool_channels.clear();
        self.audio_ctrl_rx = None;
        self.audio_rx.clear();
        self.last_client_rx_us = None;
        self.last_frame_sent_at = None;
        self.last_frame_sent_tx_dropped = 0;
        self.last_applied_pacing_bps = 0;
        self.last_applied_tail_drop_non_idr = None;
        self.last_idr_sent_at = None;
        self.desktop_tx_drain_pending = false;
        self.last_fec_sample_us = None;
        self.deferred_idr_request = false;
        self.deferred_idr_reason = None;
        self.bw_probe_pacing_boost = false;
        self.stream_b_target_window = 0;
        self.pending_window_idr_acks.clear();
        self.cancel_pipelines_tx_backpressure_hold();
        for ws in self.window_streams.values_mut() {
            ws.last_frame_sent_at = None;
            ws.last_frame_sent_tx_dropped = 0;
            ws.last_idr_sent_at = None;
            ws.tx_drain_pending = false;
            ws.deferred_idr_request = false;
            ws.deferred_idr_watchdog_only = false;
            ws.staggered_idr_at_us = None;
        }
        if self.window_streams.is_empty() {
            self.may_have_foreign_queued_media = false;
        }
        self.state = SessionState::Detached;
    }

    /// `Streaming -> Detached` 迁移时取消主桌面与全部窗口管线因旧连接 IDR 背压引入的留存周期。
    fn cancel_pipelines_tx_backpressure_hold(&mut self) {
        if self.pipeline_alive {
            if let Some(p) = self.pipeline.as_mut() {
                p.cancel_tx_backpressure_hold();
            }
        }
        for ws in self.window_streams.values_mut() {
            ws.pipeline.cancel_tx_backpressure_hold();
        }
    }

    /// 在驱动器重锚/归零会话钟后重置被控端客户端失活看门狗与饱和刷新基准。
    pub fn reset_activity_clock(&mut self, now_us: u64) {
        self.last_client_rx_us = if self.state == SessionState::Streaming {
            Some(now_us)
        } else {
            None
        };
        let media_now = if self.clock64.is_some() {
            (self.clock)()
        } else {
            now_us as u32
        };
        self.refresh_base_us = Some(media_now);
        self.last_frame_sent_at = None;
        self.last_frame_sent_tx_dropped = 0;
        self.last_idr_sent_at = None;
        self.desktop_tx_drain_pending = false;
        self.last_fec_sample_us = None;
    }

    /// Detached 期单个候选连接的握手/鉴权超时预算（微秒，H2）。
    fn detached_candidate_timeout_us(&self) -> u64 {
        let hs_us = u64::try_from(self.cfg.handshake_timeout.as_micros()).unwrap_or(u64::MAX);
        hs_us.max(self.cfg.auth.approval_timeout_us)
    }

    /// T17：Detached 期驱动拍（短超时，防 accept 饿死，坑 1）。顺序：
    /// ① 守卫（Detached 期同样计时，到线照样刷新——见 `on_disconnected`
    /// 文档的「守卫」项）；② 窗口过期 → 按红线拆管线（一次）回
    /// [`DetachOutcome::TornDown`]；③ 无连接 → 短超时 accept（真网络）；
    /// ④ 有连接 → 读新连接控制消息分发（含 T19 密码挑战与人工审批，A2/A6/A8）：
    /// Hello 鉴权终局通过 → [`DetachOutcome::Replaced`]；
    /// ReconnectRequest → [`HostSession::handle_reconnect`]（命中 →
    /// [`DetachOutcome::Resumed`]；未命中连接保持，等对端补发全新 Hello）。
    pub fn tick_detached(&mut self, now_us: u64) -> Result<DetachOutcome> {
        match self.state {
            SessionState::Detached => {}
            other => {
                return Err(Error::InvalidConfig(format!(
                    "tick_detached requires Detached state, got {other:?}"
                )))
            }
        }
        // ① 饱和守卫：Detached 期管线仍在保留（或等待重建），到线照样
        //    刷新（媒体 32 位钟域与 refresh_base_us 严格同源；未注入 clock64 时沿用 now_us）。
        let refresh_now = if self.clock64.is_some() {
            u64::from((self.clock)())
        } else {
            now_us
        };
        self.check_refresh(refresh_now)?;
        // ② 窗口过期 → 拆管线与全部窗口流（幂等：拆过即不重复）。
        if !self.resume_window.is_open(now_us)
            && (self.pipeline_alive || self.has_active_window_streams())
        {
            self.teardown_pipeline();
            return Ok(DetachOutcome::TornDown);
        }
        // ③ 无连接 → 短超时 accept（真网络模式）；超时即当拍 Waiting。
        if self.transport.is_none() {
            let Some(endpoint) = self.endpoint.as_ref() else {
                return Ok(DetachOutcome::Waiting); // mock 模式：等 offer_transport
            };
            match endpoint.accept(DETACHED_ACCEPT_TIMEOUT) {
                Ok(t) => {
                    self.peer_addr = t.remote_addr();
                    self.cfg.auth.peer_rate_limit_key = None;
                    self.pending_auth = None;
                    self.detached_resume_failures = 0;
                    self.detached_candidate_deadline_us =
                        Some(now_us.saturating_add(self.detached_candidate_timeout_us()));
                    self.transport = Some(Box::new(t));
                }
                Err(Error::Timeout(_)) => return Ok(DetachOutcome::Waiting),
                Err(e) => {
                    // 发现 2：坏 TLS 握手包等 accept 错误只计数不上抛——
                    // 单个坏候选不等于端点死亡，Detached 期继续 Waiting
                    // 等下一个连接（上抛会经 run 的 `?` 杀掉整个 host）。
                    self.accept_errors_total += 1;
                    eprintln!("rc-session host: Detached 期 accept 错误（计数继续等）: {e}");
                    return Ok(DetachOutcome::Waiting);
                }
            }
        }
        // H2：为已接纳候选锚定截止时刻（兼容 offer_transport 注入路径），超期即丢候选，
        // 防止未发送 Hello/AuthResponse 的对端永久霸占 `self.transport`。
        let timeout_us = self.detached_candidate_timeout_us();
        let deadline = *self
            .detached_candidate_deadline_us
            .get_or_insert_with(|| now_us.saturating_add(timeout_us));
        if now_us >= deadline {
            self.drop_detached_candidate("Detached 期候选连接握手超时");
            return Ok(DetachOutcome::Waiting);
        }
        // ④ 读新连接控制消息（支持 T19 多轮 Challenge/AuthResponse 与审批轮询）。
        // M1：poll 错误走坏候选丢弃纪律，不上抛杀 host。
        let events = match self
            .transport
            .as_mut()
            .expect("③ 保证 transport 存在")
            .poll(DETACHED_POLL_SLICE)
        {
            Ok(ev) => ev,
            Err(e) => {
                self.drop_detached_candidate(&format!("Detached 期候选连接 poll 失败: {e}"));
                return Ok(DetachOutcome::Waiting);
            }
        };
        for ev in events {
            match ev {
                NetEvent::Reliable(msg) => {
                    // 发现 1：decode 失败的脏消息消化——丢该候选连接
                    //（transport=None、保持 Detached）、计数后继续服务。
                    // Detached 期 host 是接受者，坏候选不等于坏会话，不得上抛杀 host。
                    let decoded = match ControlMessage::decode(&msg) {
                        Ok(m) => m,
                        Err(e) => {
                            self.drop_detached_candidate(&format!(
                                "Detached 期丢弃脏候选消息: {e}"
                            ));
                            return Ok(DetachOutcome::Waiting);
                        }
                    };
                    if self.pending_auth.is_some() {
                        return match decoded {
                            ControlMessage::AuthResponse(resp) => {
                                match self.handle_auth_response(&resp, now_us) {
                                    Ok(outcome) => Ok(self.finish_detached_auth_step(outcome)),
                                    Err(e) => {
                                        self.drop_detached_candidate(&format!(
                                            "Detached 期候选 AuthResponse 处理失败: {e}"
                                        ));
                                        Ok(DetachOutcome::Waiting)
                                    }
                                }
                            }
                            ControlMessage::OwnerAuthResponse { signature } => {
                                match self.handle_owner_auth_response(&signature, now_us) {
                                    Ok(outcome) => Ok(self.finish_detached_auth_step(outcome)),
                                    Err(e) => {
                                        self.drop_detached_candidate(&format!(
                                            "Detached 期候选 OwnerAuthResponse 处理失败: {e}"
                                        ));
                                        Ok(DetachOutcome::Waiting)
                                    }
                                }
                            }
                            other => {
                                self.drop_detached_candidate(&format!(
                                    "Detached 期鉴权中收到非法控制消息 {other:?}"
                                ));
                                Ok(DetachOutcome::Waiting)
                            }
                        };
                    }
                    return match decoded {
                        ControlMessage::Hello(hello) => {
                            match self.begin_hello_auth(&hello, now_us) {
                                Ok(outcome) => Ok(self.finish_detached_auth_step(outcome)),
                                Err(e) => {
                                    self.drop_detached_candidate(&format!(
                                        "Detached 期丢弃违规 Hello 候选: {e}"
                                    ));
                                    Ok(DetachOutcome::Waiting)
                                }
                            }
                        }
                        ControlMessage::ReconnectRequest { session_id, resume } => {
                            let req = ReconnectRequest { session_id, resume };
                            // 复核遗留（发现 1/2 同类未清尽）：候选连接上
                            // Welcome 发送失败（候选将死）不得上抛杀 host
                            // ——坏候选 ≠ 坏会话，同一吞候选纪律：计数、丢连接、
                            // 保持 Detached 继续服务。
                            match self.handle_reconnect(&req, now_us) {
                                Ok(welcome) if welcome.host_flags.resume_accepted() => {
                                    self.detached_resume_failures = 0;
                                    Ok(DetachOutcome::Resumed)
                                }
                                Ok(_) => {
                                    self.detached_resume_failures =
                                        self.detached_resume_failures.saturating_add(1);
                                    if self.detached_resume_failures >= MAX_DETACHED_RESUME_FAILURES
                                    {
                                        self.drop_detached_candidate(
                                            "Detached 期候选连续多次失败 ReconnectRequest",
                                        );
                                    }
                                    Ok(DetachOutcome::Waiting) // 首回未命中保持连接等全新 Hello；重复失败立即踢出候选
                                }
                                Err(e) => {
                                    self.drop_detached_candidate(&format!(
                                        "Detached 期候选重连 Welcome 发送失败: {e}"
                                    ));
                                    Ok(DetachOutcome::Waiting)
                                }
                            }
                        }
                        other => {
                            self.log_ignore_once(ignore_tag_host(&other));
                            continue;
                        }
                    };
                }
                NetEvent::PathChanged => {
                    self.rstats.path_changes += 1;
                }
                NetEvent::Disconnected { .. } => {
                    // 新连接在等待期断开：撤销在途审批（A8），窗口不续期（R1），回到等 accept。
                    self.cfg.approver.cancel();
                    self.pending_auth = None;
                    self.detached_candidate_deadline_us = None;
                    self.detached_resume_failures = 0;
                    self.transport = None;
                    return Ok(DetachOutcome::Waiting);
                }
                // Detached 期到达的媒体/输入事件丢弃计数（S4 同纪律）。
                NetEvent::Datagram(_) | NetEvent::ReliableUrgent(_) => {
                    self.early_events_dropped += 1;
                }
                NetEvent::Connected => {}
            }
        }
        // 本拍无控制消息但有在途审批：非阻塞轮询审批人（A7/A8）。
        if self.pending_auth.is_some() {
            match self.poll_pending_auth(now_us) {
                Ok(outcome) => return Ok(self.finish_detached_auth_step(outcome)),
                Err(e) => {
                    self.drop_detached_candidate(&format!("Detached 期审批轮询发送失败: {e}"));
                    return Ok(DetachOutcome::Waiting);
                }
            }
        }
        Ok(DetachOutcome::Waiting)
    }

    /// T17：重连裁定。命中（session_id 匹配 && resume=1 && 窗口开 &&
    /// 管线存活）→ 换绑当前 transport、复用管线（**FrameSeq 延续**）、
    /// `pipeline.request_idr()`（pending_idr 粘住直到真编出 IDR，双保险的
    /// host 侧半边）、回 Welcome{host_flags bit0=1}；未命中 → 旧管线按
    /// 红线拆除、回 Welcome{bit0=0}，**连接保持**等待对端补发全新 Hello。
    ///
    /// 返回发出的 Welcome（测试断言点）。调用前提：`self.transport` 是
    /// 新到达的连接（真网络由 `tick_detached` accept；测试经
    /// [`HostSession::offer_transport`] 注入）。
    pub fn handle_reconnect(&mut self, req: &ReconnectRequest, now_us: u64) -> Result<Welcome> {
        // H1 / #19：启用密码鉴权、自控免密会话、关闭远控总开关、禁用远程协助、禁用无密码续传、
        // 需要人工审批（fail-closed）或规范化对端 IP 不匹配时，一律拒绝未鉴权的快速 resume，
        // 迫使对端降级到全新 Hello 走完整鉴权/审批。
        let candidate_peer_ip = self
            .transport
            .as_ref()
            .and_then(|t| t.remote_addr())
            .map(|a| a.ip().to_canonical());
        let peer_ip_ok = match (self.last_peer_ip, candidate_peer_ip) {
            (Some(prev), Some(curr)) => prev == curr,
            (None, None) => true,
            (Some(_), None) | (None, Some(_)) => false,
        };
        let hit = self.cfg.auth.allow_owner_control
            && self.cfg.auth.allow_remote_assist
            && self.cfg.auth.allow_passwordless_resume
            && !self.cfg.approver.requires_user_approval()
            && self.cfg.auth.password.is_none()
            && self.authenticated_owner.is_none()
            && peer_ip_ok
            && req.resume
            && self.session_id == Some(req.session_id)
            && self.resume_window.is_open(now_us)
            && (self.pipeline_alive || self.has_active_window_streams());
        // 发现 6：resume 命中也是刷新 bit1 的消费点之一（对端
        // ReconnectRequest 到达 = 会话仍被对端持有，且此刻对端可能从未
        // 收到过带 bit1 的 Welcome——若 bit1 仍待决，本条 Welcome 补带）。
        let epoch_bit = if hit && self.pending_epoch_reset {
            HostFlags::CLOCK_EPOCH_RESET
        } else {
            0
        };
        let welcome = Welcome {
            session_id: req.session_id,
            granted: self.negotiated.unwrap_or(self.cfg.caps),
            auth_status: AuthStatus::Ok,
            host_flags: if hit {
                HostFlags(HostFlags::RESUME_ACCEPTED | epoch_bit | self.capability_host_flags())
            } else {
                HostFlags(0)
            },
        };
        // 先发后迁移（发现 1/2 同类的复核收尾）：发送失败（候选连接将死，
        // send_reliable 仅在候选已知死亡时 Err）时零副作用——状态不推进
        // Streaming、resumes 不计数、旧管线不拆（未命中臂同理），调用方
        // （tick_detached）按「坏候选 ≠ 坏会话」纪律丢弃候选即可，无需
        // 回滚。pending_epoch_reset 也在发送成功后才消费，Welcome 丢失
        // 时 bit1 待决保留、下一条补带（发现 6 语义不变）。
        let mut buf = Vec::new();
        ControlMessage::Welcome(welcome.clone()).encode(&mut buf);
        let transport = self.transport.as_mut().ok_or_else(|| {
            Error::InvalidConfig("handle_reconnect requires a live transport".into())
        })?;
        crate::send_reliable_retry_no_poll(
            transport.as_mut(),
            &buf,
            crate::HANDSHAKE_RELIABLE_RETRY_WAIT,
        )?;
        if hit {
            self.clear_pending_critical_controls();
            // 复用管线 + 主动要 IDR（R4 双保险的 host 侧；client 侧还有
            // IdrRequest{reason=2}，pending_idr 粘住语义幂等）；
            // 预编码透传模式额外置位 `passthrough_drop_until_idr`，拦断重连瞬间残留的旧 GOP 尾 P 帧。
            if let Some(p) = self.pipeline.as_mut() {
                if p.is_pre_encoded_passthrough() {
                    p.on_passthrough_downstream_drop(true);
                } else {
                    p.request_idr();
                }
            }
            for ws in self.window_streams.values_mut() {
                ws.last_frame_sent_at = None;
                ws.last_frame_sent_tx_dropped = 0;
                ws.last_idr_sent_at = None;
                ws.tx_drain_pending = false;
                ws.deferred_idr_request = false;
                ws.deferred_idr_watchdog_only = false;
                ws.staggered_idr_at_us = None;
            }
            if self.window_streams.is_empty() {
                self.may_have_foreign_queued_media = false;
            }
            self.schedule_window_idrs_on_path_switch();
            self.stream_b_target_window = 0;
            self.pending_window_idr_acks.clear();
            self.rstats.resumes += 1;
            self.state = SessionState::Streaming;
            self.detached_candidate_deadline_us = None;
            self.detached_resume_failures = 0;
            // 发现 5：resume 命中重开保持窗口——下一轮断线从新时刻起算
            // TTL，否则第二轮沿用首轮锚点，必被旧窗口过期错杀成全量重建。
            self.resume_window.reopen();
            self.pending_epoch_reset = false;
            // H6：resume 命中重置剪贴板纪元态，避免沿用断线前的基线与回声状态。
            self.reset_clipboard_epoch();
            self.tool_rx.clear();
            self.rejected_tool_channels.clear();
            self.audio_ctrl_rx = None;
            self.audio_rx.clear();
            self.last_client_rx_us = Some(now_us);
            self.last_frame_sent_at = None;
            self.last_frame_sent_tx_dropped = 0;
            self.last_applied_pacing_bps = 0;
            self.last_applied_tail_drop_non_idr = None;
            self.last_idr_sent_at = None;
            self.desktop_tx_drain_pending = false;
            self.last_fec_sample_us = None;
            self.deferred_idr_request = false;
            self.deferred_idr_reason = None;
            self.bw_probe_pacing_boost = false;
        } else {
            // H1：未命中（含密码启用时的 resume 拒绝）绝不在全新 Hello 通过鉴权
            // 与审批前拆除保留管线——保持管线存活直到保持窗口 TTL 过期或认证通过。
        }
        Ok(welcome)
    }

    /// T17：时钟饱和守卫（正常 Streaming 驱动循环每拍由 `tick` 调用；
    /// Detached 期由 `tick_detached` 调用；也可显式驱动）。
    ///
    /// 到线 → 尽力发 Bye{reason=Refresh}（无连接则跳过）→ 按红线拆管线
    /// → 回 accept（Detached，等 client 全新 Hello）。返回 true 表示已
    /// 触发。下一个全新会话的 Welcome 置 host_flags bit1=1（时钟纪元已
    /// 重置；消费点见 `pending_epoch_reset` 字段文档）。
    pub fn check_refresh(&mut self, now_us: u64) -> Result<bool> {
        // 刷新在途（发现 4/6 的配套抑制）：上一轮 Bye(Refresh) 已发出、
        // 新会话尚未落成期间不再重复触发——驱动器归零后的时钟小值会让
        // wrapping 纪元差立即越线（u32 模语义的预期行为），但此刻并不
        // 需要刷新；下一次刷新由新会话落成时重锚的 base 起算。
        if self.pending_epoch_reset {
            return Ok(false);
        }
        if self.state == SessionState::Closed {
            return Ok(false); // 已停机（幂等）
        }
        // 双端均已声明支持 32-bit 媒体时钟连续回绕且本端控制/探测 64 位钟齐备时，
        // 不再触发 70 分钟 `Bye(Refresh)` 强拆重建。
        if self.is_clock_wrap_safe_active() {
            return Ok(false);
        }
        // 发现 4：u32 会话钟的 wrapping 纪元差（全仓 wrapping 纪律）。
        // 旧判定 `now < base + threshold` 是绝对加法：base 靠近饱和一侧
        // 时和可达 8.4e9 > u32::MAX，第二次刷新数学上不可能触发。改模
        // 比较后，`now.wrapping_sub(base) >= threshold` 即「距 base 已走
        // 过 threshold（且仍在 u32 圆周的安全弧内）」——第二纪元从小值
        // 起算照常在阈值线触发，不归零钟的驱动器按阈值周期性触发。
        // base=None 视作 0：首次刷新即绝对线 now >= threshold（等价）。
        let threshold = self.reconnect.refresh_guard_us;
        let base = self.refresh_base_us.unwrap_or(0);
        if u64::from((now_us as u32).wrapping_sub(base)) < threshold {
            return Ok(false);
        }
        // 尽力发 Bye(Refresh)：无连接（Detached 无 transport）时跳过——
        // 对端的 resume 会 miss，同样收敛到全新 Hello 路径。
        if let Some(t) = self.transport.as_mut() {
            let mut buf = Vec::new();
            ControlMessage::Bye {
                reason: ByeReason::Refresh,
            }
            .encode(&mut buf);
            let _ = crate::send_reliable_retry_no_poll(
                t.as_mut(),
                &buf,
                crate::HANDSHAKE_RELIABLE_RETRY_WAIT,
            );
        }
        if self.state == SessionState::Streaming {
            let _ = self.cfg.injector.release_all_held();
            self.cancel_pipelines_tx_backpressure_hold();
        }
        if self.pipeline_alive || self.has_active_window_streams() {
            self.teardown_pipeline();
        }
        // **不立即 drop 旧连接**：QUIC 的 CONNECTION_CLOSE 会吞掉尚未 ACK
        // 的流数据，Bye 还在路上就关连接 = client 永远看不到刷新信号（只能
        // 走慢速的 resume→miss→降级路径）。保留它直到对端（收到 Bye 后
        // drop 自己的传输）触发 Disconnected，`tick_detached` 自然回收并
        // 转 accept 新连接。
        self.pending_epoch_reset = true;
        self.clock_wrap_safe = false;
        self.detached_candidate_deadline_us = None;
        self.detached_resume_failures = 0;
        // 发现 4：基准截断存 u32（会话钟域），配合上面的 wrapping 差。
        self.refresh_base_us = Some(now_us as u32);
        self.rstats.refreshes += 1;
        self.clear_pending_critical_controls();
        self.tool_rx.clear();
        self.rejected_tool_channels.clear();
        self.audio_ctrl_rx = None;
        self.audio_rx.clear();
        self.last_client_rx_us = None;
        self.last_frame_sent_at = None;
        self.last_frame_sent_tx_dropped = 0;
        self.last_applied_pacing_bps = 0;
        self.last_applied_tail_drop_non_idr = None;
        self.last_idr_sent_at = None;
        self.desktop_tx_drain_pending = false;
        self.last_fec_sample_us = None;
        self.deferred_idr_request = false;
        self.deferred_idr_reason = None;
        self.bw_probe_pacing_boost = false;
        self.stream_b_target_window = 0;
        self.pending_window_idr_acks.clear();
        for ws in self.window_streams.values_mut() {
            ws.last_frame_sent_at = None;
            ws.last_frame_sent_tx_dropped = 0;
            ws.last_idr_sent_at = None;
            ws.tx_drain_pending = false;
            ws.deferred_idr_request = false;
            ws.deferred_idr_watchdog_only = false;
            ws.staggered_idr_at_us = None;
        }
        if self.window_streams.is_empty() {
            self.may_have_foreign_queued_media = false;
        }
        self.state = SessionState::Detached;
        Ok(true)
    }

    /// Detached 期丢弃坏候选连接（发现 1/2/3：坏候选 ≠ 坏会话，旧管线
    /// 原封不动，撤销在途审批并回到等待 accept）。
    fn drop_detached_candidate(&mut self, msg: &str) {
        self.cfg.approver.cancel();
        self.pending_auth = None;
        self.detached_candidate_deadline_us = None;
        self.detached_resume_failures = 0;
        self.dirty_candidates_total += 1;
        eprintln!("rc-session host: {msg}（丢候选继续服务）");
        self.transport = None;
    }

    /// Detached 期将单步鉴权结果翻译为 [`DetachOutcome`]：
    /// - `Pending` → 保持 Detached（旧管线不动，A6）继续等待；
    /// - `Rejected` → 计数并丢弃候选连接（已回发 `Welcome{Rejected}`），旧管线不动；
    /// - `Accepted` → 拆旧管线（若存活）并落成新会话（`Replaced`）；建管线/发 Welcome
    ///   失败同样只丢候选并恢复 `session_id`。
    fn finish_detached_auth_step(&mut self, outcome: AuthStepOutcome) -> DetachOutcome {
        match outcome {
            AuthStepOutcome::Pending => DetachOutcome::Waiting,
            AuthStepOutcome::Rejected => {
                // M5：给真 QUIC 一个短排空窗口（MockTransport 忽略超时立即返回），
                // 避免 CONNECTION_CLOSE 抢先覆盖在途 Welcome{Rejected}（U11）。
                if let Some(t) = self.transport.as_mut() {
                    let _ = t.poll(Duration::from_millis(50));
                }
                // H3：拒绝出口同步撤销任何在途审批，防止 PendingApproval 期收到
                // AuthResponse 时泄漏 approver 的 in_flight 状态。
                self.cfg.approver.cancel();
                self.pending_auth = None;
                self.detached_candidate_deadline_us = None;
                self.detached_resume_failures = 0;
                self.dirty_candidates_total += 1;
                self.transport = None;
                DetachOutcome::Waiting
            }
            AuthStepOutcome::Accepted {
                session_id,
                granted,
                authenticated_owner,
            } => {
                self.pending_auth = None;
                self.detached_candidate_deadline_us = None;
                self.detached_resume_failures = 0;
                // 确认全新会话且鉴权已通过（A6 / 发现 3）：此时才拆旧管线与全部窗口流。
                if self.pipeline_alive || self.has_active_window_streams() {
                    self.teardown_pipeline();
                }
                let prev_sid = self.session_id;
                match self.finalize_session(session_id, granted) {
                    Ok(_) => {
                        self.authenticated_owner = authenticated_owner;
                        self.rstats.rebuilds += 1;
                        DetachOutcome::Replaced
                    }
                    Err(e) => {
                        self.dirty_candidates_total += 1;
                        eprintln!(
                            "rc-session host: Detached 期候选 Hello 建会话失败（丢候选继续服务）: {e}"
                        );
                        self.transport = None;
                        self.state = SessionState::Detached;
                        self.closed_reason = None;
                        self.session_id = prev_sid;
                        DetachOutcome::Waiting
                    }
                }
            }
        }
    }

    /// S6 停机序列（幂等：Closed 后再调为空操作）。
    ///
    /// `send_bye` 为 Some 时先尽力发一条 Bye（短路径、不等待确认）。
    pub(super) fn stop_with(&mut self, reason: StopReason, send_bye: Option<ByeReason>) {
        if self.state == SessionState::Closed {
            return;
        }
        if self.state == SessionState::Streaming {
            // 仍在推流控制期停机时释放被控端按住的键鼠；Detached 路径已在 `on_disconnected` 幂等释放。
            let _ = self.cfg.injector.release_all_held();
        }
        self.cfg.approver.cancel();
        self.pending_auth = None;
        self.detached_candidate_deadline_us = None;
        self.detached_resume_failures = 0;
        let mut bye_queued = false;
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
                        bye_queued = true;
                    }
                }
            }
        }
        // T17（R7）：任何路径拆管线都走停机红线（同一实现）。
        self.teardown_pipeline();
        if bye_queued {
            // 给真 QUIC 一个短排空窗口（MockTransport 忽略超时立即返回 empty），
            // 避免 `QuicTransport::drop` 立即发送 `CONNECTION_CLOSE` 吞掉尚未 ACK 的 `Bye`。
            if let Some(t) = self.transport.as_mut() {
                drain_transport_until_quiet_or_disconnected(t.as_mut(), Duration::from_millis(50));
            }
        }
        self.clear_pending_critical_controls();
        self.tool_rx.clear();
        self.rejected_tool_channels.clear();
        self.audio_ctrl_rx = None;
        self.audio_rx.clear();
        self.last_client_rx_us = None;
        self.last_frame_sent_at = None;
        self.last_frame_sent_tx_dropped = 0;
        self.last_applied_pacing_bps = 0;
        self.last_applied_tail_drop_non_idr = None;
        self.last_idr_sent_at = None;
        self.desktop_tx_drain_pending = false;
        self.last_fec_sample_us = None;
        self.deferred_idr_request = false;
        self.deferred_idr_reason = None;
        self.bw_probe_pacing_boost = false;
        self.closed_reason = Some(reason);
        self.state = SessionState::Closed;
        // 断开连接：QuicTransport 的 Drop 关闭连接（尽力 Bye 已在前面发出）。
        self.transport = None;
    }

    /// S6 停机红线的管线拆除段（同时清空工具/音频接收队列与全部窗口流；幂等）。
    pub(super) fn teardown_pipeline(&mut self) {
        self.close_all_window_streams();
        self.tool_rx.clear();
        self.rejected_tool_channels.clear();
        self.audio_ctrl_rx = None;
        self.audio_rx.clear();
        self.teardown_pipeline_only();
    }

    /// S6 停机红线的纯管线拆除段（幂等：已拆即空操作；管线引用保留供
    /// 停机账目查询，存活标记 [`Self::pipeline_alive`] 置 false；不清空工具/音频队列，
    /// 供 [`Self::reconfigure_stream`] 在不断会热切换时复用）。
    ///
    /// ① `stop_capture` → ② tick 排空到静默（交接通道空 +
    /// `has_pending_encodes()==false`，500ms 上限）→ ③ `shutdown` →
    /// ④ 末轮 tick 收编码完成并发送 → ⑤ 账目清点。反序（先 shutdown
    /// 再 tick）会把新提交发给已退出的编码线程，授权帧凭空消失。
    pub(super) fn teardown_pipeline_only(&mut self) {
        self.pending_initial_pipeline = false;
        self.pending_epoch_first_pipeline = false;
        if !self.pipeline_alive {
            return;
        }
        self.pipeline_alive = false;
        let Some(p) = self.pipeline.as_mut() else {
            return;
        };
        // ① 停采集（先于编码线程，红线见 HostPipeline::stop_capture 文档）。
        p.stop_capture();
        // ② tick 排空到静默：交接通道空 + 无在途编码；500ms 上限。
        // 发送与计数只用 transport / 计数两个字段（与 pipeline
        // 借用分字段共存，不整 self 借用）。
        let mut quiet = 0u32;
        let mut rounds = 0u32;
        let seq_offset = if p.uses_shared_frame_seq() {
            0
        } else {
            self.frame_seq_offset
        };
        while quiet < DRAIN_QUIET_ROUNDS && rounds < DRAIN_HARD_ROUNDS {
            rounds += 1;
            match p.tick((self.clock)()) {
                Ok(Some(mut datagrams)) => {
                    stamp_and_track_datagrams(
                        &mut datagrams,
                        seq_offset,
                        &mut self.last_sent_frame_seq,
                    );
                    quiet = 0;
                    // 内联发送：方法调用是整 self 借用，会与 pipeline
                    // 借用冲突；分字段（transport / 计数）直接访问。
                    if let Some(t) = self.transport.as_mut() {
                        for d in &datagrams {
                            if t.send_datagram(d).is_err() {
                                break; // 连接已死：剩余按网络丢失（S7）
                            }
                            self.datagrams_sent_total = self.datagrams_sent_total.saturating_add(1);
                        }
                    }
                }
                Ok(None) => {
                    if !p.has_pending_encodes() {
                        break;
                    }
                    quiet += 1;
                    p.wait_event(DRAIN_WAIT);
                }
                Err(_) => break, // 排空中管线报错：不强推，账目由结案兜底
            }
        }
        // ③ 停编码线程（排空已提交请求）。
        p.shutdown();
        self.encoded_frames_offset = self
            .encoded_frames_offset
            .saturating_add(p.encoded_frame_count());
        // ④ 末轮 tick 收编码完成并发送。
        if let Ok(Some(mut datagrams)) = p.tick((self.clock)()) {
            stamp_and_track_datagrams(&mut datagrams, seq_offset, &mut self.last_sent_frame_seq);
            if let Some(t) = self.transport.as_mut() {
                for d in &datagrams {
                    if t.send_datagram(d).is_err() {
                        break;
                    }
                    self.datagrams_sent_total = self.datagrams_sent_total.saturating_add(1);
                }
            }
        }
        // ⑤ 账目闭合（S6）：rc-pipeline 的 HostPipeline 只暴露不可变
        //    trace()，host 侧无法替帧写结局——这是**设计使然**：已编码
        //    发出帧的最终判定权在接收侧（controller trace），双端时间线
        //    由 `rc_pipeline::merge_traces` 收口。因此这里只**清点**：
        //    「已发出（Sent 打点）但无结局」的帧记入 sent_unresolved，
        //    摘要的 unfinished_traces = trace 未结数 − 已发出未判定数
        //    （扣除后非 0 = 真有帧在发出前凭空消失）。
        self.sent_unresolved = p
            .trace()
            .frames()
            .iter()
            .filter(|f| f.outcome().is_none() && f.at(rc_trace::Mark::Sent).is_some())
            .count() as u64;
    }

    /// 组装运行摘要。
    fn summary(&self, stop_reason: StopReason) -> HostRunSummary {
        // 调度器统计一次取齐（SchedulerStats 是 Copy；rc-pipeline 未
        // re-export 该类型，此处按字段内联，不引类型名）。
        let (encoded, unfinished, captured, dropped_stale, dropped_repeat, dropped_budget) =
            match &self.pipeline {
                Some(p) => {
                    let s = p.sched_stats();
                    (
                        s.encoded,
                        p.trace()
                            .summary()
                            .unfinished
                            .saturating_sub(self.sent_unresolved),
                        s.captured,
                        s.dropped_stale,
                        s.dropped_repeat,
                        s.dropped_budget,
                    )
                }
                None => (0, 0, 0, 0, 0, 0),
            };
        HostRunSummary {
            stop_reason,
            datagrams_sent: self.datagrams_sent_total,
            probe_datagrams_sent: self.probe_datagrams_sent_total,
            events_injected: self.events_injected_total,
            frames_encoded: encoded,
            unfinished_traces: unfinished,
            captured,
            dropped_stale,
            dropped_repeat,
            dropped_budget,
            clipboard: crate::report::ClipboardReport::from_stats(
                self.clipboard_enabled(),
                self.clipboard_stats(),
            ),
        }
    }

    /// 发现 1：Detached 期被丢弃的脏/违规候选连接数（观测点）。
    pub fn dirty_candidates(&self) -> u64 {
        self.dirty_candidates_total
    }

    /// 发现 2：Detached 期 accept 的非超时错误数（观测点）。
    pub fn accept_errors(&self) -> u32 {
        self.accept_errors_total
    }

    /// 是否处于时钟饱和刷新（`Bye(Refresh)`）待决态（尚未收到新纪元对端证据）。
    ///
    /// 供上层驱动器在 `Detached` 态区分「70 分钟纪元刷新」与普通断线：
    /// 刷新待决期间不得销毁 `HostSession` 重建，否则新 `Welcome` 将丢失 `CLOCK_EPOCH_RESET` 标志位。
    pub fn is_pending_epoch_reset(&self) -> bool {
        self.pending_epoch_reset
    }

    /// 是否已同时注入 64 位控制面时钟与跨端探测时钟（消除 71.58 分钟 `u32` 饱和的前提）。
    pub fn has_clock64_pair(&self) -> bool {
        self.clock64.is_some() && self.probe_clock64.is_some()
    }

    /// 设置当前会话是否已双端协商启用 32-bit 媒体时钟连续回绕模式（禁用 70 分钟 `Bye(Refresh)`）。
    ///
    /// 即使置为 `true`，实际生效仍受 [`Self::has_clock64_pair`] 硬门禁保护。
    pub fn set_clock_wrap_safe(&mut self, enabled: bool) {
        self.clock_wrap_safe = enabled;
    }

    /// 当前会话是否处于有效的 32-bit 时钟连续回绕模式（双端已协商且 64 位控制/探测钟齐全）。
    pub fn is_clock_wrap_safe_active(&self) -> bool {
        self.clock_wrap_safe && self.has_clock64_pair()
    }

    /// 设置应用层客户端失活看门狗超时阈值（微秒；默认 `0` 禁用以兼容离线静默单测，
    /// 生产侧推荐传入 [`super::HOST_CLIENT_IDLE_TIMEOUT_US`] = 8s）。
    pub fn set_client_idle_timeout_us(&mut self, timeout_us: u64) {
        self.client_idle_timeout_us = timeout_us;
    }

    /// 查询当前配置的应用层客户端失活看门狗超时阈值（微秒；`0` 表示禁用）。
    pub fn client_idle_timeout_us(&self) -> u64 {
        self.client_idle_timeout_us
    }

    /// 返回自最近一次收到控制端可靠消息（或进入 `Streaming`/`Resumed`/`Replaced` 锚点）
    /// 以来经过的微秒数（时间注入口径；未处于已锚定 `Streaming` 时返回 `0`）。
    pub fn idle_since_last_client_rx_us(&self, now_us: u64) -> u64 {
        match self.last_client_rx_us {
            Some(last) => now_us.saturating_sub(last),
            None => 0,
        }
    }

    /// 当前断线重连配置。
    pub fn reconnect_config(&self) -> &ReconnectConfig {
        &self.reconnect
    }

    /// 断线/重连统计（报告与测试的观测点）。
    pub fn reconnect_stats(&self) -> ReconnectStats {
        self.rstats
    }

    /// 管线代数：每创建/替换/重建一次管线严格递增 +1。窗口内 resume 不变；过期拆除后的下一个
    /// 全新会话或热重建 +1。这是「管线不拆」与算力自适应跨代重置检测的可观测判据。
    pub fn pipeline_generation(&self) -> u64 {
        self.pipeline_generation
    }
}
