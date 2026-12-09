// ─────────────────────────────────────────────────────────────────
// 配置与审批抽象（全项目唯一审批 trait，T22 直接消费）
// ─────────────────────────────────────────────────────────────────

use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use zeroize::Zeroize;

use crate::proto::{AuthMethod, SessionParams};

use super::owner_ticket::{OwnerReplayCache, OwnerTicketSigner, OwnerTicketVerifier};
use super::rate_limit::AuthRateLimiter;
#[cfg(doc)]
use super::HostAuthenticator;
use super::{DEFAULT_AUTH_ITERATIONS, DEFAULT_AUTH_TIMEOUT_US, DEFAULT_CLIENT_AUTH_TIMEOUT_US};

/// host 侧鉴权配置。
#[derive(Clone)]
pub struct HostAuthConfig {
    /// 共享密码。`None` = 不启用密码鉴权（此时 `Hello.auth_method == Password` 一律拒绝）。
    pub password: Option<String>,
    /// 挑战迭代次数（进 `AuthChallenge`；测试可用小值如 64 加速状态机用例）。
    pub iterations: u32,
    /// 人工确认超时（微秒，会话钟）；超时按拒绝处理。
    pub approval_timeout_us: u64,
    /// 是否允许本机被远程控制（含同账号本人凭 `OwnerTicket` 自控及他人远程协助的总门控）。
    /// 默认 `true` 以保持现有 CLI/单测与桌面端行为不变；置 `false` 时即使合法 `OwnerTicket` 也会被立即拒绝。
    pub allow_owner_control: bool,
    /// 是否允许远程协助（`AuthMethod::None` / `AuthMethod::Password`）。
    /// 默认 `true` 以保持现有 CLI/单测行为不变；UI 层应按开关传入实际值。
    pub allow_remote_assist: bool,
    /// 自控免密票据校验器（`Some` 时接受 `AuthMethod::OwnerTicket`）。
    pub owner_verifier: Option<Arc<dyn OwnerTicketVerifier>>,
    /// 跨多轮 `HostSession` 实例共享的已消费 `ticket_id` 防重放缓存（`None` 时每实例独立构造）。
    pub replay_cache: Option<Arc<Mutex<OwnerReplayCache>>>,
    /// 可注入的当前 Unix 秒时钟（`None` 时默认读取系统 Unix 秒）。
    pub unix_time_fn: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
    /// 跨连接共享的口令爆破失败退避限流器（`None` 时不启用口令限流）。
    pub rate_limiter: Option<Arc<Mutex<AuthRateLimiter>>>,
    /// 本次入站连接的显式限流来源键（如 `device:<did>`、`signal:<peer_id>` 或 `relay:anon`）；
    /// `None` 时回退为去端口后的对端 IP（`ip:<remote_addr.ip()>`）。
    pub peer_rate_limit_key: Option<String>,
    /// 是否允许无密码会话在断线保持窗口内走 `ReconnectRequest` 快速续传（#19）。
    /// 默认 `true` 保持 CLI/单测兼容；需人工审批（`approver.requires_user_approval()`）或
    /// 显式设为 `false` 时，强制退回完整 `Hello` 鉴权/审批流。
    pub allow_passwordless_resume: bool,
}

impl fmt::Debug for HostAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostAuthConfig")
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("iterations", &self.iterations)
            .field("approval_timeout_us", &self.approval_timeout_us)
            .field("allow_owner_control", &self.allow_owner_control)
            .field("allow_remote_assist", &self.allow_remote_assist)
            .field("owner_verifier", &self.owner_verifier.is_some())
            .field("replay_cache", &self.replay_cache.is_some())
            .field("unix_time_fn", &self.unix_time_fn.is_some())
            .field("rate_limiter", &self.rate_limiter.is_some())
            .field("peer_rate_limit_key", &self.peer_rate_limit_key)
            .field("allow_passwordless_resume", &self.allow_passwordless_resume)
            .finish()
    }
}

impl Default for HostAuthConfig {
    fn default() -> Self {
        Self {
            password: None,
            iterations: DEFAULT_AUTH_ITERATIONS,
            approval_timeout_us: DEFAULT_AUTH_TIMEOUT_US,
            allow_owner_control: true,
            allow_remote_assist: true,
            owner_verifier: None,
            replay_cache: None,
            unix_time_fn: None,
            rate_limiter: None,
            peer_rate_limit_key: None,
            allow_passwordless_resume: true,
        }
    }
}

impl Zeroize for HostAuthConfig {
    fn zeroize(&mut self) {
        if let Some(p) = &mut self.password {
            p.zeroize();
        }
        self.password = None;
    }
}

/// client 侧鉴权配置。
#[derive(Clone)]
pub struct ClientAuthConfig {
    /// 共享密码。`None` = 以 `AuthMethod::None` 握手（T14 原行为，不变）。
    pub password: Option<String>,
    /// 鉴权全流程超时（微秒，会话钟）。
    pub auth_timeout_us: u64,
    /// 自控免密票据签名器（`Some` 时优先以 `AuthMethod::OwnerTicket` 握手）。
    pub owner_signer: Option<Arc<dyn OwnerTicketSigner>>,
}

impl fmt::Debug for ClientAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientAuthConfig")
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("auth_timeout_us", &self.auth_timeout_us)
            .field("owner_signer", &self.owner_signer.is_some())
            .finish()
    }
}

impl Default for ClientAuthConfig {
    fn default() -> Self {
        Self {
            password: None,
            auth_timeout_us: DEFAULT_CLIENT_AUTH_TIMEOUT_US,
            owner_signer: None,
        }
    }
}

impl Zeroize for ClientAuthConfig {
    fn zeroize(&mut self) {
        if let Some(p) = &mut self.password {
            p.zeroize();
        }
        self.password = None;
    }
}

/// 一次连接审批请求：审批 UI 需要展示的全部信息（T22 弹窗文案的唯一
/// 信息源）。由 [`HostAuthenticator`] 在首次进入等待确认时组装，经
/// [`ConnectionApprover::submit`] 递给实现方。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequest {
    /// 回显 `Hello.session_id`。
    pub session_id: u64,
    /// 对端传输层地址（`QuicEndpoint` accept 得到，非 client 自报；经
    /// `on_hello` 的 `remote_addr` 参数进入状态机）。
    pub remote_addr: SocketAddr,
    /// Hello 请求参数（弹窗展示「请求 1920x1080@60」）。
    pub requested: SessionParams,
    /// Hello 声明的鉴权方式。
    pub auth_method: AuthMethod,
    /// 密码校验是否已通过（未启用密码 = `false`）。先鉴权后审批：密码
    /// 失败根本不会走到审批，能到达 submit 的只有「已通过」或「无密码
    /// 要求」两种（T22 弹窗据此显示「密码已验证」/「未启用密码」）。
    pub password_verified: bool,
}

/// 审批裁决（M2-7 接受弹窗的应答值）。超时**不**在此枚举——无人应答
/// 的超时由 [`HostAuthenticator::poll_approval`] 按注入时钟判成
/// `Rejected`，实现方不感知超时。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalVerdict {
    /// 接受本次连接。
    Accepted,
    /// 拒绝（含弹窗点「拒绝」）。
    Rejected,
}

/// 连接审批人——M2-7 接受弹窗的**联动位**（全项目唯一审批抽象，
/// T22 实装托盘弹窗版，本卡交付 trait 与内置替身）。
///
/// 为什么三方法全部非阻塞而不是回调/阻塞：quinn 的 accept/connect
/// 本就是阻塞式（`quic.rs:253/303`），会话驱动循环靠短超时 poll 推进——
/// 审批人若在循环里阻塞等人，心跳、采集、编码全部停摆。实现方（T22
/// 的托盘弹窗、测试替身）在独立线程更新共享状态，会话循环每拍来问
/// 一次；超时判定收敛在会话层（[`HostAuthenticator::poll_approval`] 的
/// 注入 `now_us`），trait 方法不携带时间（铁律 4）。
pub trait ConnectionApprover: Send {
    /// 提交一次审批请求（弹窗出现）。同一时刻至多一个在途请求；
    /// 在途期间再次 submit 属实现方 bug，实现可 panic 于 debug、
    /// 覆盖于 release。
    fn submit(&mut self, req: &ApprovalRequest);
    /// 非阻塞取裁决：`None` = 仍在等待（弹窗未答 / 无在途请求）；
    /// `Some` = 终局。
    fn poll_verdict(&mut self) -> Option<ApprovalVerdict>;
    /// 撤销在途审批（client 在等待期断开 / 会话被终止）；弹窗应随之
    /// 关闭。无在途请求时为幂等 no-op。
    fn cancel(&mut self);
    /// 是否需要人工/策略审批确认（#19 fail-closed 默认 `true`）。
    ///
    /// 仅全自动放行的 [`AutoApprover`] 覆写为 `false`；任何交互式审批器或拒绝器
    /// 均禁止无密码 `ReconnectRequest` 快速续传绕过审批。
    fn requires_user_approval(&self) -> bool {
        true
    }
}

/// 即时接受的审批人：无头 CLI 默认 / 测试基线（submit 即 Accepted，
/// cancel no-op）。
#[derive(Debug, Default, Clone, Copy)]
pub struct AutoApprover;

impl ConnectionApprover for AutoApprover {
    fn submit(&mut self, _req: &ApprovalRequest) {}

    fn poll_verdict(&mut self) -> Option<ApprovalVerdict> {
        Some(ApprovalVerdict::Accepted)
    }

    fn cancel(&mut self) {}

    fn requires_user_approval(&self) -> bool {
        false
    }
}

/// 一律拒绝的审批人：远程运维锁主机 / CI 验证拒绝路径（T22 的
/// `--approval deny` 消费）。
#[derive(Debug, Default, Clone, Copy)]
pub struct DenyApprover;

impl ConnectionApprover for DenyApprover {
    fn submit(&mut self, _req: &ApprovalRequest) {}

    fn poll_verdict(&mut self) -> Option<ApprovalVerdict> {
        Some(ApprovalVerdict::Rejected)
    }

    fn cancel(&mut self) {}
}

/// 脚本化审批人：按给定序列回放（`None` = 等待，`Some` = 终局）；序列
/// 耗尽后恒返回末项，测试不会悬死。T22 落地弹窗时的行为参考样板。
#[derive(Debug, Clone)]
pub struct ScriptedApprover {
    responses: Vec<Option<ApprovalVerdict>>,
    cursor: usize,
    in_flight: bool,
}

impl ScriptedApprover {
    /// 以给定的非阻塞裁决序列构造脚本化审批人。
    pub fn new(responses: Vec<Option<ApprovalVerdict>>) -> Self {
        Self {
            responses,
            cursor: 0,
            in_flight: false,
        }
    }
}

impl ConnectionApprover for ScriptedApprover {
    fn submit(&mut self, _req: &ApprovalRequest) {
        debug_assert!(
            !self.in_flight,
            "ScriptedApprover::submit called while another request is already in flight"
        );
        self.in_flight = true;
    }

    fn poll_verdict(&mut self) -> Option<ApprovalVerdict> {
        if !self.in_flight || self.responses.is_empty() {
            return None;
        }
        let v = self.responses[self.cursor];
        if self.cursor + 1 < self.responses.len() {
            self.cursor += 1;
        }
        if v.is_some() {
            self.in_flight = false;
        }
        v
    }

    fn cancel(&mut self) {
        self.in_flight = false;
    }
}
