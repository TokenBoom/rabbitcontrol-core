use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::server_config::parse_device_id_input;

use super::super::addr::sanitize_tcp_candidate_addrs;
use super::super::shared_state::SharedState;
use super::super::types::{OutgoingSignalMsg, TcpPunchCoordIncoming, TcpPunchRequestIncoming};
use super::SignalClientHandle;

impl SignalClientHandle {
    /// 向服务端发送 TCP P2P 打洞候选交换请求（`tcp_punch_offer`，不携带 `nonce`）。
    pub fn send_tcp_punch_offer(
        &self,
        target_id: &str,
        session_id: &str,
        public_tcp_addrs: Vec<String>,
        lan_tcp_addrs: Vec<String>,
    ) -> Result<(), String> {
        self.send_tcp_punch_offer_with_nonce(
            target_id,
            session_id,
            public_tcp_addrs,
            lan_tcp_addrs,
            None,
        )
    }

    /// 向服务端发送携带可选本轮 `nonce` 的 TCP P2P 打洞候选交换请求（`tcp_punch_offer`）。
    pub fn send_tcp_punch_offer_with_nonce(
        &self,
        target_id: &str,
        session_id: &str,
        public_tcp_addrs: Vec<String>,
        lan_tcp_addrs: Vec<String>,
        nonce: Option<&str>,
    ) -> Result<(), String> {
        if !self.shared.enabled {
            return Err("未启用信令服务器".to_string());
        }
        let normalized_target = parse_device_id_input(target_id)
            .ok_or_else(|| "目标设备码格式无效，请输入 9 位数字设备码".to_string())?;
        let trimmed_sid = session_id.trim();
        if trimmed_sid.is_empty() {
            return Err("tcp_punch_offer 会话标识不能为空".to_string());
        }
        let clean_pub = sanitize_tcp_candidate_addrs(public_tcp_addrs);
        let clean_lan = sanitize_tcp_candidate_addrs(lan_tcp_addrs);
        let clean_nonce = nonce
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        // 发送新 Offer 前驱逐同 session_id 的全部陈旧条目（含历史 nonce 与错误），防多轨/重试乱序误消费。
        {
            let mut coords = self
                .shared
                .pending_tcp_punch_coords
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            coords.retain(|(s, _), _| s != trimmed_sid);
        }
        {
            let now = Instant::now();
            let mut history = self
                .shared
                .tcp_punch_offer_history
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            history
                .retain(|_, (_, ts)| now.saturating_duration_since(*ts) <= Duration::from_secs(20));
            let entry = history.entry(trimmed_sid.to_string()).or_insert((0, now));
            entry.0 = entry.0.saturating_add(1);
            entry.1 = now;
        }
        self.shared.send_msg(&OutgoingSignalMsg::TcpPunchOffer {
            target_id: normalized_target,
            session_id: trimmed_sid.to_string(),
            public_tcp_addrs: clean_pub,
            lan_tcp_addrs: clean_lan,
            nonce: clean_nonce,
        })
    }

    /// 阻塞等待匹配 `session_id` 的服务端 `tcp_punch_coord` 协调消息（以不超过 `50ms` 的切片响应 `cancel`、断连或 `stop()`）。
    pub fn wait_tcp_punch_coord(
        &self,
        session_id: &str,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Option<TcpPunchCoordIncoming> {
        self.wait_tcp_punch_coord_with_nonce(session_id, None, None, timeout, cancel)
    }

    /// 阻塞等待匹配 `(session_id, expected_nonce)` 的服务端 `tcp_punch_coord`；
    /// 当收到该 `session_id` 的定向错误、信令连接代际号变化（断连/停机）或 `cancel` 置位时立即返回 `None`。
    pub fn wait_tcp_punch_coord_with_nonce(
        &self,
        session_id: &str,
        expected_nonce: Option<&str>,
        expected_conn_gen: Option<u64>,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Option<TcpPunchCoordIncoming> {
        const WAIT_SLICE_MAX: Duration = Duration::from_millis(50);

        let sid = session_id.trim();
        let conn_gen = expected_conn_gen
            .unwrap_or_else(|| self.shared.signal_conn_gen.load(Ordering::Acquire));
        if sid.is_empty()
            || cancel.load(Ordering::Acquire)
            || self.shared.stop_flag.load(Ordering::Acquire)
            || self.shared.signal_conn_gen.load(Ordering::Acquire) != conn_gen
        {
            return None;
        }
        let offer_meta = self
            .shared
            .tcp_punch_offer_history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(sid)
            .copied();
        let nonce_key = expected_nonce.map(str::trim).unwrap_or("").to_string();
        let exact_key = (sid.to_string(), nonce_key.clone());
        let unscoped_key = (sid.to_string(), String::new());
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .shared
            .pending_tcp_punch_coords
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        loop {
            let now = Instant::now();
            SharedState::purge_expired_tcp_punch_coords_locked(&mut guard, now);
            if let Some((_, entry)) = guard.remove(&exact_key) {
                return entry.ok();
            }
            if !nonce_key.is_empty() {
                // 会话级错误（Err）可经 unscoped_key 提前唤醒；无 nonce 的 coord 仅在该 session_id
                // 仅发过 1 轮 Offer 且到达时间不早于本轮发送时兼容放行，同 session_id 多轮重试严禁消费无 nonce coord 防毒化。
                let action = guard.get(&unscoped_key).map(|(ts, entry)| match entry {
                    Err(_) => offer_meta.is_none_or(|(_, sent_at)| *ts >= sent_at),
                    Ok(_) => offer_meta.is_some_and(|(cnt, sent_at)| cnt <= 1 && *ts >= sent_at),
                });
                if action == Some(true) {
                    if let Some((_, entry)) = guard.remove(&unscoped_key) {
                        return entry.ok();
                    }
                }
            }
            if cancel.load(Ordering::Acquire)
                || self.shared.stop_flag.load(Ordering::Acquire)
                || self.shared.signal_conn_gen.load(Ordering::Acquire) != conn_gen
            {
                return None;
            }
            if now >= deadline {
                return None;
            }
            let wait_for = (deadline - now).min(WAIT_SLICE_MAX);
            let (next_guard, _) = self
                .shared
                .tcp_punch_cv
                .wait_timeout(guard, wait_for)
                .unwrap_or_else(|e| e.into_inner());
            guard = next_guard;
        }
    }

    /// 原子执行「记录信令代际号 → 发送 `tcp_punch_offer` → 等待匹配 `(session_id, nonce)` 的 `tcp_punch_coord`」。
    ///
    /// 适用于控制端 Tier 2b TCP P2P 直连与后台服务/Agent 跨进程 IPC 代理单步调用，
    /// 避免拆分两步时在 IPC 往返间隙丢失协调帧或因连接重连引发代际号错配。
    #[allow(clippy::too_many_arguments)]
    pub fn exchange_tcp_punch_coord(
        &self,
        target_id: &str,
        session_id: &str,
        public_tcp_addrs: Vec<String>,
        lan_tcp_addrs: Vec<String>,
        nonce: Option<&str>,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<TcpPunchCoordIncoming, String> {
        if cancel.load(Ordering::Acquire) || self.shared.stop_flag.load(Ordering::Acquire) {
            return Err("TCP P2P 协调已取消".to_string());
        }
        if timeout.is_zero() {
            return Err("等待服务端 tcp_punch_coord 超时".to_string());
        }
        let conn_gen = self.signal_conn_gen();
        self.send_tcp_punch_offer_with_nonce(
            target_id,
            session_id,
            public_tcp_addrs,
            lan_tcp_addrs,
            nonce,
        )
        .map_err(|e| format!("发送 tcp_punch_offer 失败: {e}"))?;
        self.wait_tcp_punch_coord_with_nonce(session_id, nonce, Some(conn_gen), timeout, cancel)
            .ok_or_else(|| {
                if cancel.load(Ordering::Acquire) {
                    "TCP P2P 协调已取消".to_string()
                } else {
                    "等待服务端 tcp_punch_coord 超时".to_string()
                }
            })
    }

    /// 非阻塞弹出指定 `session_id` 对应的未过期入站 `tcp_punch_request`（超出 `ttl` 或 20s 缓存上限则丢弃）。
    pub fn pop_tcp_punch_request_for_session(
        &self,
        session_id: &str,
        ttl: Duration,
    ) -> Option<TcpPunchRequestIncoming> {
        let sid = session_id.trim();
        if sid.is_empty() {
            return None;
        }
        let now = Instant::now();
        let mut q = self
            .shared
            .pending_tcp_punch_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        SharedState::purge_expired_tcp_punch_requests_locked(&mut q, now);
        let pos = q.iter().position(|r| r.session_id == sid)?;
        let item = q.remove(pos)?;
        if now.saturating_duration_since(item.received_at) <= ttl {
            Some(item)
        } else {
            None
        }
    }

    /// 非阻塞按 FIFO 顺序弹出任意一条未过期入站 `tcp_punch_request`（自动跳过并丢弃超过 `ttl` 的条目）。
    pub fn pop_any_tcp_punch_request(&self, ttl: Duration) -> Option<TcpPunchRequestIncoming> {
        let now = Instant::now();
        let mut q = self
            .shared
            .pending_tcp_punch_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        SharedState::purge_expired_tcp_punch_requests_locked(&mut q, now);
        while let Some(item) = q.pop_front() {
            if now.saturating_duration_since(item.received_at) <= ttl {
                return Some(item);
            }
        }
        None
    }
}
