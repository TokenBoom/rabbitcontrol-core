//! M2-5 鉴权：手写 SHA-256 / HMAC-SHA256 / PBKDF2-HMAC-SHA256、密码挑战
//! 应答纯状态机、与 M2-7 接受弹窗的轮询联动位。
//!
//! # 为什么手写哈希而不是引 ring/rustls/sha2
//!
//! 本项目纪律「纯 Rust 不引重型依赖」，为单个哈希函数拉进 TLS 栈不值得；
//! SHA-256 核心约百行，以 FIPS 180-4 / RFC 4231 / 公开 PBKDF2 向量逐字节
//! 钉死正确性。
//!
//! # 安全边界（文档化取舍）
//!
//! - 密码以 `String` 常驻内存、不做内存擦除（zeroize）：零依赖优先的取舍，
//!   M4 服务化引入 Keychain 时一并处理。
//! - 信道加密与 host 身份由 QUIC TLS 1.3 + 固定信任证书负责；本模块不做
//!   PAKE/SRP，口令认证失败退避限流由 [`AuthRateLimiter`] 提供跨连接保护。
//! - 盐生成是本模块唯一的随机性来源（OS 熵 16 字节）；核心 proof 函数纯
//!   确定性，便于离线测试。

mod approval;
mod client;
mod crypto;
mod host;
mod owner_ticket;
mod rate_limit;

pub use approval::{
    ApprovalRequest, ApprovalVerdict, AutoApprover, ClientAuthConfig, ConnectionApprover,
    DenyApprover, HostAuthConfig, ScriptedApprover,
};
pub use client::{ClientAuthAction, ClientAuthenticator};
pub use crypto::{compute_proof, verify_proof};
pub use host::{HostAuthAction, HostAuthenticator};
pub use owner_ticket::{
    OwnerReplayCache, OwnerTicketSigner, OwnerTicketVerifier, VerifiedOwnerTicket,
};
pub use rate_limit::{
    derive_peer_rate_limit_key, AuthRateLimiter, AUTH_RATE_LIMIT_FAILURE_THRESHOLD,
    AUTH_RATE_LIMIT_IDLE_EXPIRE_SECS, AUTH_RATE_LIMIT_MAX_BACKOFF_SECS,
    AUTH_RATE_LIMIT_MAX_ENTRIES,
};

#[cfg(test)]
use crypto::{pbkdf2_hmac_sha256, sha256, HmacSha256};
#[cfg(test)]
use owner_ticket::OWNER_REPLAY_CACHE_CAP;

#[cfg(test)]
mod rate_limit_tests;
#[cfg(test)]
mod tests;

/// 默认 PBKDF2 迭代次数（写入 AuthChallenge）。release 单次计算毫秒级，
/// 握手一次性成本；防离线字典攻击的最低强度线。
pub const DEFAULT_AUTH_ITERATIONS: u32 = 10_000;

/// 默认鉴权/审批超时（微秒）：host 侧人工确认的默认等待窗口（30s）。
pub const DEFAULT_AUTH_TIMEOUT_US: u64 = 30_000_000;

/// client 侧默认鉴权全流程超时（微秒）：`DEFAULT_AUTH_TIMEOUT_US + 15s`（45s，
/// T22 U6），确保 host 30s 审批弹窗等待期间 client 不会先于 host 超时。
pub const DEFAULT_CLIENT_AUTH_TIMEOUT_US: u64 = DEFAULT_AUTH_TIMEOUT_US + 15_000_000;
