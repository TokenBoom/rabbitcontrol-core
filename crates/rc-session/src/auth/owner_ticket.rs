// ─────────────────────────────────────────────────────────────────
// 自控免密签名票据（OwnerTicket PoP）抽象（密码学签验经 trait 注入）
// ─────────────────────────────────────────────────────────────────

use std::collections::{HashSet, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

use rc_types::Result;

use crate::proto::AUTH_SALT_LEN;

/// 已消费 `ticket_id` 防重放表容量上限（FIFO 有界淘汰 + O(1) 判重）。
pub(super) const OWNER_REPLAY_CACHE_CAP: usize = 256;

/// 默认生产 Unix 秒时钟（仅在 `HostAuthConfig::unix_time_fn` 为 `None` 时使用）。
///
/// 系统时钟回拨至 1970 之前时 fail-closed 返回 `u64::MAX`，使所有 `now >= expires_at` 校验恒判定为过期（#45 #5）。
pub(super) fn default_unix_time_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(u64::MAX)
}

/// 经 host 验签通过的自控免密票据元数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOwnerTicket {
    /// 票据唯一 ID（防重放键）。
    pub ticket_id: String,
    /// 签发用户 ID。
    pub user_id: String,
    /// 主控端设备 ID。
    pub caller_device_id: String,
    /// 主控端设备公钥十六进制表示。
    pub caller_pubkey_hex: String,
    /// 被控端目标设备 ID。
    pub target_device_id: String,
    /// 关联会话 ID 字符串。
    pub session_id_str: String,
    /// 票据过期时间戳（Unix 秒）。
    pub expires_at_unix_sec: u64,
}

/// client 侧自控免密票据签名器（密码学操作通过 trait 注入）。
pub trait OwnerTicketSigner: Send + Sync {
    /// 返回序列化后的 `owner_grant` 票据载荷（放入 `Hello.auth_payload`）。
    fn ticket_payload(&self) -> Vec<u8>;
    /// 使用主控端私钥对挑战 `(hello_session_id, salt)` 签名（1..=128 字节）。
    fn sign_challenge(&self, hello_session_id: u64, salt: &[u8; AUTH_SALT_LEN]) -> Result<Vec<u8>>;
}

/// host 侧自控免密票据校验器（密码学操作通过 trait 注入）。
pub trait OwnerTicketVerifier: Send + Sync {
    /// 返回当前验签器绑定的机主 `user_id`（若有），用于主机侧后台会话跨重连隔离与切号即刻清理。
    fn expected_user_id(&self) -> Option<&str> {
        None
    }
    /// 校验票据签名、受众与过期时间（`now_unix_sec`），成功返回 [`VerifiedOwnerTicket`]。
    fn verify_ticket(&self, payload: &[u8], now_unix_sec: u64) -> Result<VerifiedOwnerTicket>;
    /// 校验 client 侧 `OwnerAuthResponse` 对挑战 `(hello_session_id, salt)` 的 PoP 签名。
    fn verify_challenge_signature(
        &self,
        ticket: &VerifiedOwnerTicket,
        hello_session_id: u64,
        salt: &[u8; AUTH_SALT_LEN],
        signature: &[u8],
    ) -> Result<()>;
}

/// 有界已消费 `ticket_id` 防重放表（`VecDeque` 维持插入序 + `HashSet` O(1) 判重）。
#[derive(Debug, Default)]
pub struct OwnerReplayCache {
    order: VecDeque<String>,
    seen: HashSet<String>,
}

impl OwnerReplayCache {
    /// 构造空的自控票据防重放缓存（可跨 `HostSession` 实例共享）。
    pub fn new() -> Self {
        Self::default()
    }

    /// 只读检查 `ticket_id` 是否已被消费（不写入缓存，供挑战前预检使用，#45 #6）。
    pub fn contains(&self, ticket_id: &str) -> bool {
        self.seen.contains(ticket_id)
    }

    /// 若 `ticket_id` 尚未消费则写入并返回 `true`；已消费过则返回 `false`。
    pub fn insert_if_new(&mut self, ticket_id: &str) -> bool {
        if self.seen.contains(ticket_id) {
            return false;
        }
        if self.order.len() >= OWNER_REPLAY_CACHE_CAP {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
        let owned = ticket_id.to_owned();
        self.seen.insert(owned.clone());
        self.order.push_back(owned);
        true
    }
}
