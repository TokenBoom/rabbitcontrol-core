// ─────────────────────────────────────────────────────────────────
// HostAuthenticator（host 侧纯状态机）
// ─────────────────────────────────────────────────────────────────

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroize;

use crate::proto::{
    AuthChallenge, AuthMethod, AuthResponse, AuthStatus, Hello, AUTH_SALT_LEN, MAX_AUTH_ITERATIONS,
    MAX_OWNER_SIGNATURE_LEN, MAX_OWNER_TICKET_PAYLOAD_LEN,
};

use super::approval::{ApprovalRequest, ApprovalVerdict, ConnectionApprover, HostAuthConfig};
use super::crypto::verify_proof;
use super::owner_ticket::{default_unix_time_sec, OwnerReplayCache, VerifiedOwnerTicket};
use super::rate_limit::derive_peer_rate_limit_key;

/// host 侧动作（由 `HostSession` 翻译成线上消息与断开）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostAuthAction {
    /// 发 `Welcome{auth_status=ChallengeRequired}`（过程消息：granted 填
    /// 预裁定真值但 client 必须忽略）。仅在「确认器首次返回等待」且本次
    /// 握手尚未发过过程消息时出现一次——密码路径 Challenge 已自带过程
    /// 消息，不会重复出现。
    NotifyPending,
    /// 依次发 `Welcome{ChallengeRequired}` + `AuthChallenge`（顺序固定）。
    Challenge(AuthChallenge),
    /// 终局：发 `Welcome{auth_status}`；`Rejected` 在发送后**立即断开**传输层。
    Conclude(AuthStatus),
    /// 本拍无事（等待 `AuthResponse` / 人工确认）。
    Wait,
}

enum HostState {
    /// 尚未收到 Hello。
    Init,
    /// 已发密码 Challenge，等待 AuthResponse。
    AwaitingResponse {
        salt: [u8; AUTH_SALT_LEN],
        iterations: u32,
        pending_request: ApprovalRequest,
        /// 与 `on_hello_at` 门禁一致的口令限流来源键。
        rate_limit_key: String,
        /// 首次轮询时锚定的挑战计时起点（微秒，会话钟），防未认证对端永久占用连接（H2）。
        started_at_us: Option<u64>,
    },
    /// 已发自控挑战，等待 OwnerAuthResponse。
    AwaitingOwnerResponse {
        session_id: u64,
        salt: [u8; AUTH_SALT_LEN],
        ticket: VerifiedOwnerTicket,
        /// 首次轮询时锚定的挑战计时起点（微秒，会话钟）。
        started_at_us: Option<u64>,
    },
    /// 等待人工确认（无密码路径行 1，或密码校验通过后的行 5）。
    PendingApproval {
        request: ApprovalRequest,
        submitted: bool,
        started_at_us: Option<u64>,
        process_notified: bool,
    },
    /// 鉴权已终局。
    Concluded,
}

/// host 侧鉴权纯状态机（transport 无关；`HostSession` 消费其动作，
/// 不自己发明任何鉴权分支）。
pub struct HostAuthenticator {
    cfg: HostAuthConfig,
    state: HostState,
    authenticated_owner: Option<VerifiedOwnerTicket>,
    replay_cache: Arc<Mutex<OwnerReplayCache>>,
}

impl Drop for HostAuthenticator {
    fn drop(&mut self) {
        self.cfg.zeroize();
    }
}

impl HostAuthenticator {
    /// 按配置构造 host 侧鉴权状态机（若 `cfg.replay_cache` 为 `Some` 则复用该共享防重放表）。
    pub fn new(cfg: HostAuthConfig) -> Self {
        let replay_cache = cfg
            .replay_cache
            .clone()
            .unwrap_or_else(|| Arc::new(Mutex::new(OwnerReplayCache::default())));
        Self::with_replay_cache(cfg, replay_cache)
    }

    /// 以共享的防重放缓存构造（供 `HostSession` 跨候选/重连持久化已消费 `ticket_id`）。
    pub(crate) fn with_replay_cache(
        cfg: HostAuthConfig,
        replay_cache: Arc<Mutex<OwnerReplayCache>>,
    ) -> Self {
        Self {
            cfg,
            state: HostState::Init,
            authenticated_owner: None,
            replay_cache,
        }
    }

    fn now_unix_sec(&self) -> u64 {
        self.cfg
            .unix_time_fn
            .as_ref()
            .map(|f| f())
            .unwrap_or_else(default_unix_time_sec)
    }

    /// 收到 Hello 的裁定（使用配置注入的 `unix_time_fn` 或默认系统 Unix 秒）。
    /// `remote_addr` 为 accept 得到的对端传输层地址（进入 [`ApprovalRequest`]
    /// 的唯一途径——弹窗不得展示 client 自报地址）。
    pub fn on_hello(&mut self, hello: &Hello, remote_addr: SocketAddr) -> HostAuthAction {
        let now_unix_sec = self.now_unix_sec();
        self.on_hello_at(hello, remote_addr, now_unix_sec)
    }

    /// 收到 Hello 的确定性裁定（显式注入 `now_unix_sec`，供离线单测与状态机直测使用）。
    pub fn on_hello_at(
        &mut self,
        hello: &Hello,
        remote_addr: SocketAddr,
        now_unix_sec: u64,
    ) -> HostAuthAction {
        self.authenticated_owner = None;

        if hello.auth_method == AuthMethod::OwnerTicket {
            if !self.cfg.allow_owner_control {
                return self.reject("owner remote control is disabled".into());
            }
            if hello.auth_payload.is_empty()
                || hello.auth_payload.len() > MAX_OWNER_TICKET_PAYLOAD_LEN
            {
                return self.reject(format!(
                    "Hello.auth_payload length {} invalid for AuthMethod::OwnerTicket",
                    hello.auth_payload.len()
                ));
            }
            let Some(verifier) = self.cfg.owner_verifier.as_ref() else {
                return self.reject(
                    "client requested OwnerTicket auth, but host has no owner_verifier configured"
                        .into(),
                );
            };
            let ticket = match verifier.verify_ticket(&hello.auth_payload, now_unix_sec) {
                Ok(t) => t,
                Err(e) => {
                    return self.reject(format!("owner ticket verification failed: {e}"));
                }
            };
            let already_replayed = {
                let cache = self.replay_cache.lock().unwrap_or_else(|e| e.into_inner());
                cache.contains(&ticket.ticket_id)
            };
            if already_replayed {
                return self.reject(format!(
                    "owner ticket replay rejected (ticket_id={})",
                    ticket.ticket_id
                ));
            }
            let mut salt = [0u8; AUTH_SALT_LEN];
            OsRng.fill_bytes(&mut salt);
            self.state = HostState::AwaitingOwnerResponse {
                session_id: hello.session_id,
                salt,
                ticket,
                started_at_us: None,
            };
            return HostAuthAction::Challenge(AuthChallenge {
                salt,
                iterations: 1,
            });
        }

        if !self.cfg.allow_owner_control || !self.cfg.allow_remote_assist {
            return self.reject(format!(
                "remote control or assist is disabled (allow_owner_control={}, allow_remote_assist={}); {:?} auth is not allowed",
                self.cfg.allow_owner_control, self.cfg.allow_remote_assist, hello.auth_method
            ));
        }

        let has_password = self.cfg.password.is_some();

        match (
            has_password,
            hello.auth_method,
            hello.auth_payload.is_empty(),
        ) {
            // 行 1：无密码 + None + 空载荷 → 进入等待确认（不发过程消息，AutoApprover 首拍即 Ok）
            (false, AuthMethod::None, true) => {
                let request = ApprovalRequest {
                    session_id: hello.session_id,
                    remote_addr,
                    requested: hello.requested,
                    auth_method: hello.auth_method,
                    password_verified: false,
                };
                self.state = HostState::PendingApproval {
                    request,
                    submitted: false,
                    started_at_us: None,
                    process_notified: false,
                };
                HostAuthAction::Wait
            }
            // 无密码 + None + 非空载荷 → 协议违规拒绝
            (false, AuthMethod::None, false) => self.reject(format!(
                "Hello.auth_payload must be empty for AuthMethod::None (got {} bytes)",
                hello.auth_payload.len()
            )),
            // 行 2：无密码 + Password（任意载荷）→ 不支持该方式
            (false, AuthMethod::Password, _) => self.reject(
                "client requested Password auth, but host has no password configured".into(),
            ),
            // 行 3：有密码 + None → host 要求凭据，client 拒给
            (true, AuthMethod::None, _) => {
                self.reject("host requires Password auth, but client offered None".into())
            }
            // 行 4：有密码 + Password + 非空载荷 → 密码绝不进 Hello
            (true, AuthMethod::Password, false) => self.reject(format!(
                "Hello.auth_payload must be empty for AuthMethod::Password (got {} bytes)",
                hello.auth_payload.len()
            )),
            // 行 5：有密码 + Password + 空载荷 → 先过口令限流门禁（严格在 OwnerTicket 早退之后），
            // 再生成一次性随机盐并发挑战
            (true, AuthMethod::Password, true) => {
                let rate_limit_key = derive_peer_rate_limit_key(
                    self.cfg.peer_rate_limit_key.as_deref(),
                    remote_addr,
                );
                if let Some(limiter) = self.cfg.rate_limiter.as_ref() {
                    let check_res = {
                        let guard = limiter.lock().unwrap_or_else(|e| e.into_inner());
                        guard.check(&rate_limit_key, now_unix_sec)
                    };
                    if let Err(retry_after) = check_res {
                        return self.reject(format!(
                            "password auth rate-limited for key={rate_limit_key} (retry_after={retry_after}s)"
                        ));
                    }
                }
                let mut salt = [0u8; AUTH_SALT_LEN];
                OsRng.fill_bytes(&mut salt);
                let iterations = self.cfg.iterations.clamp(1, MAX_AUTH_ITERATIONS);
                let pending_request = ApprovalRequest {
                    session_id: hello.session_id,
                    remote_addr,
                    requested: hello.requested,
                    auth_method: hello.auth_method,
                    password_verified: true,
                };
                self.state = HostState::AwaitingResponse {
                    salt,
                    iterations,
                    pending_request,
                    rate_limit_key,
                    started_at_us: None,
                };
                HostAuthAction::Challenge(AuthChallenge { salt, iterations })
            }
            (_, AuthMethod::OwnerTicket, _) => unreachable!("handled above"),
        }
    }

    /// 收到 AuthResponse 的裁定（只应出现在密码 Challenge 之后；否则视为
    /// 协议违规并 `Conclude(Rejected)`——宁拒不猜）。使用配置注入的 `unix_time_fn` 或默认系统 Unix 秒。
    pub fn on_auth_response(&mut self, response: &AuthResponse) -> HostAuthAction {
        let now_unix_sec = self.now_unix_sec();
        self.on_auth_response_at(response, now_unix_sec)
    }

    /// 收到 AuthResponse 的确定性裁定（显式注入 `now_unix_sec`，供离线单测与状态机直测使用）。
    ///
    /// 在调用 PBKDF2 `verify_proof` 之前以短锁再次校验限流窗口，命中退避直接拒绝以阻断 CPU 放大；
    /// 锁绝不跨越 PBKDF2 计算。
    pub fn on_auth_response_at(
        &mut self,
        response: &AuthResponse,
        now_unix_sec: u64,
    ) -> HostAuthAction {
        let prev = std::mem::replace(&mut self.state, HostState::Init);
        match prev {
            HostState::AwaitingResponse {
                salt,
                iterations,
                pending_request,
                rate_limit_key,
                ..
            } => {
                if let Some(limiter) = self.cfg.rate_limiter.as_ref() {
                    let check_res = {
                        let guard = limiter.lock().unwrap_or_else(|e| e.into_inner());
                        guard.check(&rate_limit_key, now_unix_sec)
                    };
                    if let Err(retry_after) = check_res {
                        return self.reject(format!(
                            "password auth response rate-limited before PBKDF2 for key={rate_limit_key} (retry_after={retry_after}s)"
                        ));
                    }
                }
                let verified = self.cfg.password.as_deref().is_some_and(|pwd| {
                    verify_proof(pwd.as_bytes(), &salt, iterations, &response.proof)
                });
                if verified {
                    if let Some(limiter) = self.cfg.rate_limiter.as_ref() {
                        let mut guard = limiter.lock().unwrap_or_else(|e| e.into_inner());
                        guard.record_success(&rate_limit_key);
                    }
                    self.state = HostState::PendingApproval {
                        request: pending_request,
                        submitted: false,
                        started_at_us: None,
                        // 密码路径的 Challenge 已自带过程 Welcome{ChallengeRequired}，
                        // 等待人工确认期绝不再重复发 NotifyPending。
                        process_notified: true,
                    };
                    HostAuthAction::Wait
                } else {
                    if let Some(limiter) = self.cfg.rate_limiter.as_ref() {
                        let mut guard = limiter.lock().unwrap_or_else(|e| e.into_inner());
                        guard.record_failure(&rate_limit_key, now_unix_sec);
                    }
                    self.reject("password proof verification failed".into())
                }
            }
            _ => self.reject("unexpected AuthResponse without prior AuthChallenge".into()),
        }
    }

    /// 收到 `OwnerAuthResponse` 的裁定（仅应出现在 `OwnerTicket` Challenge 之后；
    /// PoP 验签通过即直接 `Conclude(AuthStatus::Ok)`，免密码免审批弹窗）。
    pub fn on_owner_auth_response(&mut self, signature: &[u8]) -> HostAuthAction {
        let prev = std::mem::replace(&mut self.state, HostState::Init);
        match prev {
            HostState::AwaitingOwnerResponse {
                session_id,
                salt,
                ticket,
                ..
            } => {
                if signature.is_empty() || signature.len() > MAX_OWNER_SIGNATURE_LEN {
                    return self.reject(format!(
                        "invalid OwnerAuthResponse signature length: {}",
                        signature.len()
                    ));
                }
                let Some(verifier) = self.cfg.owner_verifier.as_ref() else {
                    return self.reject("owner_verifier missing during OwnerAuthResponse".into());
                };
                match verifier.verify_challenge_signature(&ticket, session_id, &salt, signature) {
                    Ok(()) => {
                        let is_fresh = {
                            let mut cache =
                                self.replay_cache.lock().unwrap_or_else(|e| e.into_inner());
                            cache.insert_if_new(&ticket.ticket_id)
                        };
                        if !is_fresh {
                            return self.reject(format!(
                                "owner ticket replay rejected (ticket_id={})",
                                ticket.ticket_id
                            ));
                        }
                        self.authenticated_owner = Some(ticket);
                        self.state = HostState::Concluded;
                        HostAuthAction::Conclude(AuthStatus::Ok)
                    }
                    Err(e) => self.reject(format!(
                        "owner challenge signature verification failed: {e}"
                    )),
                }
            }
            _ => self
                .reject("unexpected OwnerAuthResponse without prior OwnerTicket challenge".into()),
        }
    }

    /// 本次握手已通过自控 PoP 认证的票据元数据（仅 `OwnerTicket` 认证成功后为 `Some`）。
    pub fn authenticated_owner(&self) -> Option<&VerifiedOwnerTicket> {
        self.authenticated_owner.as_ref()
    }

    /// 每拍轮询人工确认（会话循环对未终局鉴权恒调；`now_us` 注入驱动
    /// `approval_timeout_us` 超时判定，铁律 4）。首次进入等待确认时向
    /// approver `submit` 一条 [`ApprovalRequest`]（先鉴权后审批：密码
    /// 失败的路径不会走到 submit），此后每拍 `poll_verdict`，裁决或
    /// 超时出终局；client 等待期断开时由会话层调 `approver.cancel()`。
    pub fn poll_approval(
        &mut self,
        now_us: u64,
        approver: &mut dyn ConnectionApprover,
    ) -> HostAuthAction {
        if let HostState::AwaitingResponse { started_at_us, .. }
        | HostState::AwaitingOwnerResponse { started_at_us, .. } = &mut self.state
        {
            let start = *started_at_us.get_or_insert(now_us);
            if now_us.saturating_sub(start) >= self.cfg.approval_timeout_us {
                let timeout_us = self.cfg.approval_timeout_us;
                return self.reject(format!(
                    "challenge response timed out after {timeout_us} us"
                ));
            }
            return HostAuthAction::Wait;
        }
        let HostState::PendingApproval {
            request,
            submitted,
            started_at_us,
            process_notified,
        } = &mut self.state
        else {
            return HostAuthAction::Wait;
        };

        if !*submitted {
            approver.submit(request);
            *submitted = true;
            *started_at_us = Some(now_us);
        }

        match approver.poll_verdict() {
            Some(ApprovalVerdict::Accepted) => {
                self.state = HostState::Concluded;
                HostAuthAction::Conclude(AuthStatus::Ok)
            }
            Some(ApprovalVerdict::Rejected) => {
                self.reject("connection rejected by approver".into())
            }
            None => {
                let start = started_at_us.unwrap_or(now_us);
                if now_us.saturating_sub(start) >= self.cfg.approval_timeout_us {
                    approver.cancel();
                    let timeout_us = self.cfg.approval_timeout_us;
                    return self.reject(format!("approval timed out after {timeout_us} us"));
                }
                if !*process_notified {
                    *process_notified = true;
                    HostAuthAction::NotifyPending
                } else {
                    HostAuthAction::Wait
                }
            }
        }
    }

    /// 鉴权是否已终局（终局后会话层停止调用上面三个方法）。
    pub fn concluded(&self) -> bool {
        matches!(self.state, HostState::Concluded)
    }

    /// 统一拒绝出口：仅向本端 stderr 记录原因（A5：绝不把原因文本送上网络），
    /// 并置终局为 `AuthStatus::Rejected`。
    fn reject(&mut self, reason: String) -> HostAuthAction {
        eprintln!("[rc-session/auth] host rejected connection: {reason}");
        self.state = HostState::Concluded;
        HostAuthAction::Conclude(AuthStatus::Rejected)
    }
}
