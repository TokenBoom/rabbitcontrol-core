// ─────────────────────────────────────────────────────────────────
// ClientAuthenticator（client 侧纯状态机）
// ─────────────────────────────────────────────────────────────────

use zeroize::Zeroize;

use crate::proto::{
    AuthChallenge, AuthMethod, AuthResponse, AuthStatus, Welcome, MAX_OWNER_SIGNATURE_LEN,
};

use super::approval::ClientAuthConfig;
use super::crypto::compute_proof;

/// client 侧动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientAuthAction {
    /// 终局成功（终局 `Welcome{Ok}`）：进入 Connected。
    Done,
    /// 发送 `AuthResponse`。
    Respond(AuthResponse),
    /// 发送 `OwnerAuthResponse`。
    RespondOwner(Vec<u8>),
    /// 过程通知（收到 `Welcome{ChallengeRequired}`）：等待挑战或终局，不发消息。
    Waiting,
    /// 终局失败：断开。字符串为本端呈现原因（stderr/日志用，**不上线**）。
    Failed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientState {
    Initial,
    Waiting,
    Responded,
    Done,
    Failed,
}

/// client 侧鉴权纯状态机（transport 无关）。
pub struct ClientAuthenticator {
    cfg: ClientAuthConfig,
    hello_session_id: u64,
    state: ClientState,
    hello_sent_at_us: Option<u64>,
}

impl Drop for ClientAuthenticator {
    fn drop(&mut self) {
        self.cfg.zeroize();
    }
}

impl ClientAuthenticator {
    /// 按配置构造 client 侧鉴权状态机（`hello_session_id` 默认 0；需要 PoP 签名时
    /// 可用 [`Self::with_session_id`] 或 [`Self::set_session_id`]）。
    pub fn new(cfg: ClientAuthConfig) -> Self {
        Self::with_session_id(cfg, 0)
    }

    /// 按配置与 `Hello.session_id` 构造 client 侧鉴权状态机。
    pub fn with_session_id(cfg: ClientAuthConfig, hello_session_id: u64) -> Self {
        Self {
            cfg,
            hello_session_id,
            state: ClientState::Initial,
            hello_sent_at_us: None,
        }
    }

    /// 更新本次握手的 `Hello.session_id`（供 PoP 签名绑定本次握手会话）。
    pub fn set_session_id(&mut self, hello_session_id: u64) {
        self.hello_session_id = hello_session_id;
    }

    /// 构造 Hello 的鉴权位：配置 `owner_signer` 时优先发 `(AuthMethod::OwnerTicket, payload)`；
    /// 否则有密码发 `(AuthMethod::Password, 空)`，无密码发 `(AuthMethod::None, 空)`。
    /// **密码绝不进 Hello。**
    pub fn hello_auth(&self) -> (AuthMethod, Vec<u8>) {
        if let Some(ref signer) = self.cfg.owner_signer {
            return (AuthMethod::OwnerTicket, signer.ticket_payload());
        }
        match self.cfg.password {
            Some(_) => (AuthMethod::Password, Vec::new()),
            None => (AuthMethod::None, Vec::new()),
        }
    }

    /// 记录 Hello 发出时刻（auth 超时窗口起点，会话钟注入）。
    pub fn on_hello_sent(&mut self, now_us: u64) {
        self.hello_sent_at_us = Some(now_us);
    }

    /// 收到 Welcome 的处置：`Ok` → `Done`（仅握手期）、`ChallengeRequired` →
    /// `Waiting`（进入 Authenticating，显式忽略 `granted`）、`Rejected` → `Failed`。
    pub fn on_welcome(&mut self, welcome: &Welcome) -> ClientAuthAction {
        if matches!(self.state, ClientState::Done | ClientState::Failed) {
            self.state = ClientState::Failed;
            return ClientAuthAction::Failed(
                "protocol violation: received Welcome after authentication concluded".into(),
            );
        }

        match welcome.auth_status {
            AuthStatus::Ok => {
                self.state = ClientState::Done;
                ClientAuthAction::Done
            }
            AuthStatus::ChallengeRequired => {
                // 显式忽略过程 Welcome 的 granted 字段（坑 5：其为预裁定值，
                // client 只能以终局 Welcome{Ok}.granted 为准）。
                let _ = welcome.granted;
                self.state = ClientState::Waiting;
                ClientAuthAction::Waiting
            }
            AuthStatus::Rejected => {
                self.state = ClientState::Failed;
                if welcome.host_flags.busy_controlled() {
                    ClientAuthAction::Failed(
                        "HostBusyControlled: host already has an active controller".into(),
                    )
                } else {
                    ClientAuthAction::Failed("authentication rejected by host".into())
                }
            }
        }
    }

    /// 收到 `AuthChallenge`：仅在 `Waiting` 态接受，否则 `Failed`（协议违规）；
    /// 若配置了 `owner_signer` 则调用 PoP 签名返回 `RespondOwner`，否则同步计算密码 proof 返回 `Respond`。
    pub fn on_challenge(&mut self, challenge: &AuthChallenge) -> ClientAuthAction {
        if self.state != ClientState::Waiting {
            self.state = ClientState::Failed;
            return ClientAuthAction::Failed(
                "protocol violation: received AuthChallenge before Welcome{ChallengeRequired}"
                    .into(),
            );
        }

        if let Some(ref signer) = self.cfg.owner_signer {
            match signer.sign_challenge(self.hello_session_id, &challenge.salt) {
                Ok(sig) => {
                    if sig.is_empty() || sig.len() > MAX_OWNER_SIGNATURE_LEN {
                        self.state = ClientState::Failed;
                        return ClientAuthAction::Failed(format!(
                            "owner_signer produced invalid signature length {}",
                            sig.len()
                        ));
                    }
                    self.state = ClientState::Responded;
                    return ClientAuthAction::RespondOwner(sig);
                }
                Err(e) => {
                    self.state = ClientState::Failed;
                    return ClientAuthAction::Failed(format!(
                        "owner challenge signing failed: {e}"
                    ));
                }
            }
        }

        let Some(ref password) = self.cfg.password else {
            self.state = ClientState::Failed;
            return ClientAuthAction::Failed(
                "host requested password challenge, but client has no password configured".into(),
            );
        };

        let proof = compute_proof(password.as_bytes(), &challenge.salt, challenge.iterations);
        self.state = ClientState::Responded;
        ClientAuthAction::Respond(AuthResponse { proof })
    }

    /// 超时复核：`true` = 已越 `auth_timeout_us` 窗口，应断开。
    /// 终局（`Done`/`Failed`）后恒 `false`。
    pub fn poll_timeout(&mut self, now_us: u64) -> bool {
        if matches!(self.state, ClientState::Done | ClientState::Failed) {
            return false;
        }
        let Some(t0) = self.hello_sent_at_us else {
            return false;
        };
        if now_us < t0 {
            // 时钟纪元回跳（如 resume 被拒降级后驱动器归零会话钟）：重锚起点，
            // 避免 saturating_sub 恒为 0 导致鉴权超时失效（M7）。
            self.hello_sent_at_us = Some(now_us);
            return false;
        }
        if now_us - t0 >= self.cfg.auth_timeout_us {
            self.state = ClientState::Failed;
            return true;
        }
        false
    }
}
