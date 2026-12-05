//! P2P UDP 打洞反风暴全局速率预算、对端 5 秒冷却器与结构化遥测/根因归因。

use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::debug_log::P2pFailCause;
use crate::nat::{canonicalize_socket_addr, NatType};

use super::types::{IMMEDIATE_ACK_BURST, MAX_AUX_SOCKETS_BIRTHDAY_CAP, MAX_AUX_SOCKETS_HARD_CAP};

/// 为反应式 `IMMEDIATE_ACK_BURST` 与已确认对端周期 Ack 保留的预算余量（同时用于总包余量与每秒反应式 PPS 封顶余量）。
pub(super) const REACTIVE_ACK_HEADROOM: u32 = (IMMEDIATE_ACK_BURST as u32) * 2;

/// 同一对端设备的 P2P 打洞冷却窗口（5 秒内快速重连自动降级为 `phase1_only` 防风暴）。
pub const PEER_PUNCH_COOLDOWN: Duration = Duration::from_secs(5);

/// 进程级对端打洞冷却表的最大缓存条目数（超出时淘汰最旧记录）。
pub const MAX_PEER_COOLDOWN_ENTRIES: usize = 256;

/// `rx_from_sample` 去重采样上限。
const MAX_RX_FROM_SAMPLES: usize = 4;

/// P2P UDP 打洞反风暴预算配置（支持标准建连、轻量复探、切网复探与仅 Phase 1 降级）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PunchBudgetConfig {
    /// Phase 1（`0..350ms`）最大发包速率（包/秒）。
    pub phase1_max_pps: u32,
    /// Phase 1 最大辅助套接字数。
    pub phase1_max_aux: usize,
    /// Phase 1 阶段内累计发包上限。
    pub max_phase1_pkts: u32,
    /// Phase 2a（`350ms..1.2s`）最大发包速率（包/秒）。
    pub phase2a_max_pps: u32,
    /// Phase 2a 最大辅助套接字数。
    pub phase2a_max_aux: usize,
    /// Phase 2b（`1.2s+`）最大发包速率（包/秒）。
    pub phase2b_max_pps: u32,
    /// 全程最大辅助套接字总数（跨双轨共享上限）。
    pub max_aux_sockets: usize,
    /// 全程最大 UDP 发包总数（跨双轨共享上限）。
    pub max_total_pkts: u32,
    /// 可选的预算硬时长上限（如 `light_reprobe` 为 `2.5s`）。
    pub max_duration: Option<Duration>,
}

impl PunchBudgetConfig {
    /// 标准初次建连反风暴预算：
    /// - Phase 1 (`0..350ms`): `60 pps`, `0 aux`, `<= 25 pkts`
    /// - Phase 2a (`350ms..1.2s`): `120 pps`, `<= 16 aux`
    /// - Phase 2b (`1.2s+`): `180 pps`, `<= 48 aux`, 全程 `<= 600 pkts`
    pub const fn standard() -> Self {
        Self {
            phase1_max_pps: 60,
            phase1_max_aux: 0,
            max_phase1_pkts: 25,
            phase2a_max_pps: 120,
            phase2a_max_aux: 16,
            phase2b_max_pps: 180,
            max_aux_sockets: MAX_AUX_SOCKETS_HARD_CAP,
            max_total_pkts: 600,
            max_duration: None,
        }
    }

    /// 非对称生日攻击预算（专用于 `Cone/Seq ↔ ApdmRandom/AdmRandom`，例如蜂窝 CGNAT ↔ 家宽锥形 NAT）：
    /// - Phase 1 (`0..350ms`): `60 pps`, `0 aux`, `<= 25 pkts`
    /// - Phase 2a (`350ms..1.2s`): `320 pps`, `<= 64 aux`
    /// - Phase 2b (`1.2s+`): `320 pps`, `<= 128 aux`, 全程 `<= 2400 pkts`
    ///
    /// 保持温和发包节拍（~15 KB/s，避免打满多级路由器 conntrack）的同时加快 Cone 侧预开洞速度，
    /// 在 6.5s 内接近完整覆盖 2048 个 Kronecker-Phi 端口（间距 31–32），配合对称侧错峰新波次规避 `nf_conntrack` 投毒。
    pub const fn birthday_asymmetric() -> Self {
        Self {
            phase1_max_pps: 60,
            phase1_max_aux: 0,
            max_phase1_pkts: 25,
            phase2a_max_pps: 320,
            phase2a_max_aux: 64,
            phase2b_max_pps: 320,
            max_aux_sockets: MAX_AUX_SOCKETS_BIRTHDAY_CAP,
            max_total_pkts: 2_400,
            max_duration: None,
        }
    }

    /// 按双端 NAT 组合选择默认初次打洞预算：
    /// - 双端均为随机对称 NAT（`ApdmRandom`/`AdmRandom`）返回 [`Self::phase1_only`]（`<= 25 pkts / 60 pps / 0 aux`）；
    /// - 非对称随机对称场景（`Cone/Seq ↔ ApdmRandom/AdmRandom`）返回 [`Self::birthday_asymmetric`]；
    /// - 其余组合返回 [`Self::standard`]。
    pub const fn for_nat_pair(self_nat: NatType, peer_nat: NatType) -> Self {
        let self_rand = self_nat.is_symmetric_random();
        let peer_rand = peer_nat.is_symmetric_random();
        if self_rand && peer_rand {
            return Self::phase1_only();
        }
        let self_cone_or_seq = self_nat.is_cone() || self_nat.is_symmetric_seq();
        let peer_cone_or_seq = peer_nat.is_cone() || peer_nat.is_symmetric_seq();
        if (self_rand && peer_cone_or_seq) || (self_cone_or_seq && peer_rand) {
            Self::birthday_asymmetric()
        } else {
            Self::standard()
        }
    }

    /// 轻量后台复探预算（`<= 30 pps`, `<= 8 aux`, `<= 80 pkts`, 最长 `2.5s`）。
    pub const fn light_reprobe() -> Self {
        Self {
            phase1_max_pps: 30,
            phase1_max_aux: 0,
            max_phase1_pkts: 15,
            phase2a_max_pps: 30,
            phase2a_max_aux: 8,
            phase2b_max_pps: 30,
            max_aux_sockets: 8,
            max_total_pkts: 80,
            max_duration: Some(Duration::from_millis(2_500)),
        }
    }

    /// 切网后主动复探预算（`<= 80 pps`, `<= 16 aux`, `<= 180 pkts`）。
    pub const fn network_change_reprobe() -> Self {
        Self {
            phase1_max_pps: 60,
            phase1_max_aux: 0,
            max_phase1_pkts: 25,
            phase2a_max_pps: 80,
            phase2a_max_aux: 16,
            phase2b_max_pps: 80,
            max_aux_sockets: 16,
            max_total_pkts: 180,
            max_duration: None,
        }
    }

    /// 仅 Phase 1 冷却降级预算（`<= 60 pps`, `0 aux`, `<= 25 pkts`）。
    pub const fn phase1_only() -> Self {
        Self {
            phase1_max_pps: 60,
            phase1_max_aux: 0,
            max_phase1_pkts: 25,
            phase2a_max_pps: 60,
            phase2a_max_aux: 0,
            phase2b_max_pps: 60,
            max_aux_sockets: 0,
            max_total_pkts: 25,
            max_duration: None,
        }
    }

    /// 对两份预算配置逐字段取交集上限（较严格者生效），用于对外部传入的大预算施加硬封顶。
    pub fn min_with(self, cap: Self) -> Self {
        let max_duration = match (self.max_duration, cap.max_duration) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        Self {
            phase1_max_pps: self.phase1_max_pps.min(cap.phase1_max_pps),
            phase1_max_aux: self.phase1_max_aux.min(cap.phase1_max_aux),
            max_phase1_pkts: self.max_phase1_pkts.min(cap.max_phase1_pkts),
            phase2a_max_pps: self.phase2a_max_pps.min(cap.phase2a_max_pps),
            phase2a_max_aux: self.phase2a_max_aux.min(cap.phase2a_max_aux),
            phase2b_max_pps: self.phase2b_max_pps.min(cap.phase2b_max_pps),
            max_aux_sockets: self.max_aux_sockets.min(cap.max_aux_sockets),
            max_total_pkts: self.max_total_pkts.min(cap.max_total_pkts),
            max_duration,
        }
    }

    /// 返回该配置允许的最高发包速率上限（包/秒）。
    pub const fn max_pps(&self) -> u32 {
        let m = if self.phase1_max_pps > self.phase2a_max_pps {
            self.phase1_max_pps
        } else {
            self.phase2a_max_pps
        };
        if m > self.phase2b_max_pps {
            m
        } else {
            self.phase2b_max_pps
        }
    }
}

impl Default for PunchBudgetConfig {
    fn default() -> Self {
        Self::standard()
    }
}

/// 单次成功预扣发包配额的租约快照（用于硬不可达内核错精确退款，避免跨 1 秒窗口错退或突破 `burst_cap`）。
#[derive(Debug, Clone, Copy)]
pub(super) struct PacketLease {
    sec_window_epoch: u64,
    burst_cap: f64,
}

#[derive(Debug)]
struct BudgetInner {
    started_at: Option<Instant>,
    tokens: f64,
    last_refill: Option<Instant>,
    total_pkts: u32,
    aux_reserved: usize,
    capped: bool,
    sec_window_start: Option<Instant>,
    sec_window_epoch: u64,
    sec_window_pkts: u32,
    peak_pps: u32,
}

/// 跨双轨（Track A + Track B）共享的线程安全 UDP 打洞速率、总包数与辅助套接字预算器。
#[derive(Debug)]
pub struct SharedPunchRateBudget {
    config: PunchBudgetConfig,
    inner: Mutex<BudgetInner>,
}

impl SharedPunchRateBudget {
    /// 基于指定配置构造新的共享预算器。
    pub fn new(config: PunchBudgetConfig) -> Self {
        Self {
            config,
            inner: Mutex::new(BudgetInner {
                started_at: None,
                tokens: 0.0,
                last_refill: None,
                total_pkts: 0,
                aux_reserved: 0,
                capped: false,
                sec_window_start: None,
                sec_window_epoch: 0,
                sec_window_pkts: 0,
                peak_pps: 0,
            }),
        }
    }

    /// 返回当前预算器的静态配置。
    pub const fn config(&self) -> PunchBudgetConfig {
        self.config
    }

    /// 返回自该共享预算首次激活起经过的时长（确保双轨模式下延迟起跑的 Track B 与 Track A 共用阶段推进基线，不被 Phase 1 总包上限饿死）。
    pub(super) fn shared_elapsed_since_start(
        &self,
        fallback_start: Instant,
        now: Instant,
    ) -> Duration {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let start = *inner.started_at.get_or_insert(fallback_start);
        now.saturating_duration_since(start)
    }

    /// 申请最多 `n` 个发包配额，同时受当前阶段 `phase_max_pps` 令牌桶、1 秒滑窗与总包上限约束。
    pub fn try_take_packets(&self, n: u32, phase_max_pps: u32, now: Instant) -> u32 {
        self.try_take_packets_with_cap(n, phase_max_pps, self.config.max_total_pkts, now)
    }

    /// 申请最多 `n` 个发包配额，并额外受当前阶段累计包数上限 `phase_max_total`（如 Phase 1 的 `25`）约束。
    pub fn try_take_packets_with_cap(
        &self,
        n: u32,
        phase_max_pps: u32,
        phase_max_total: u32,
        now: Instant,
    ) -> u32 {
        self.try_take_packets_with_lease(n, phase_max_pps, phase_max_total, now)
            .0
    }

    /// 申请 1 个发包配额并返回带滑窗代次与突发上限的 [`PacketLease`]，供硬不可达退款精确回滚。
    pub(super) fn try_take_packet_lease(
        &self,
        phase_max_pps: u32,
        phase_max_total: u32,
        now: Instant,
    ) -> Option<PacketLease> {
        let (granted, lease) =
            self.try_take_packets_with_lease(1, phase_max_pps, phase_max_total, now);
        (granted > 0).then_some(lease)
    }

    fn try_take_packets_with_lease(
        &self,
        n: u32,
        phase_max_pps: u32,
        phase_max_total: u32,
        now: Instant,
    ) -> (u32, PacketLease) {
        let zero_lease = PacketLease {
            sec_window_epoch: 0,
            burst_cap: 4.0,
        };
        if n == 0 {
            return (0, zero_lease);
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let effective_pps = phase_max_pps.min(self.config.max_pps());
        let effective_total = phase_max_total.min(self.config.max_total_pkts);

        if effective_pps == 0 || effective_total == 0 {
            inner.capped = true;
            return (0, zero_lease);
        }

        let burst_cap = ((f64::from(effective_pps)) * 0.06)
            .clamp(4.0, 12.0)
            .min(f64::from(effective_pps));
        if let Some(prev) = inner.last_refill {
            if now > prev {
                let dt = now.duration_since(prev).as_secs_f64();
                inner.tokens = (inner.tokens + dt * f64::from(effective_pps)).min(burst_cap);
                inner.last_refill = Some(now);
            } else {
                inner.tokens = inner.tokens.min(burst_cap);
            }
        } else {
            inner.tokens = burst_cap;
            inner.last_refill = Some(now);
        }

        match inner.sec_window_start {
            Some(win_start) if now < win_start => {}
            Some(win_start) if now.duration_since(win_start) < Duration::from_secs(1) => {}
            _ => {
                inner.sec_window_start = Some(now);
                inner.sec_window_epoch = inner.sec_window_epoch.wrapping_add(1);
                inner.sec_window_pkts = 0;
            }
        }

        let avail_tokens = inner.tokens.floor().max(0.0) as u32;
        let avail_sec = effective_pps.saturating_sub(inner.sec_window_pkts);
        let avail_total = effective_total.saturating_sub(inner.total_pkts);
        let granted = n.min(avail_tokens).min(avail_sec).min(avail_total);

        if granted > 0 {
            inner.tokens = (inner.tokens - f64::from(granted)).max(0.0);
            inner.total_pkts = inner.total_pkts.saturating_add(granted);
            inner.sec_window_pkts = inner.sec_window_pkts.saturating_add(granted);
            if inner.sec_window_pkts > inner.peak_pps {
                inner.peak_pps = inner.sec_window_pkts;
            }
        }
        if granted < n {
            inner.capped = true;
        }
        (
            granted,
            PacketLease {
                sec_window_epoch: inner.sec_window_epoch,
                burst_cap,
            },
        )
    }

    /// 为已通过校验的对端响应包申请立即 Ack 连发配额，并额外受调用方 `max_pps_cap` 与 `max_total_cap` 交集封顶：
    /// 同时受 `min(config.max_total_pkts, max_total_cap)` 与每秒反应式 PPS 封顶
    /// （`min(config.max_pps(), max_pps_cap) + REACTIVE_ACK_HEADROOM`）约束，
    /// 既防止主动探测占满每秒配额后饿死收尾握手，也杜绝外部大共享预算绕过双随机对称 `25 pkts / 60 pps` 硬顶。
    pub(super) fn try_take_reactive_ack_packets_capped(
        &self,
        n: u32,
        max_pps_cap: u32,
        max_total_cap: u32,
        now: Instant,
    ) -> u32 {
        if n == 0 {
            return 0;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let max_pps = self.config.max_pps().min(max_pps_cap);
        let max_total = self.config.max_total_pkts.min(max_total_cap);
        if max_pps == 0 || max_total == 0 {
            inner.capped = true;
            return 0;
        }
        match inner.sec_window_start {
            Some(win_start) if now < win_start => {}
            Some(win_start) if now.duration_since(win_start) < Duration::from_secs(1) => {}
            _ => {
                inner.sec_window_start = Some(now);
                inner.sec_window_epoch = inner.sec_window_epoch.wrapping_add(1);
                inner.sec_window_pkts = 0;
            }
        }
        let reactive_sec_ceiling = max_pps.saturating_add(REACTIVE_ACK_HEADROOM);
        let avail_sec = reactive_sec_ceiling.saturating_sub(inner.sec_window_pkts);
        let avail_total = max_total.saturating_sub(inner.total_pkts);
        let granted = n.min(avail_sec).min(avail_total);
        if granted > 0 {
            inner.total_pkts = inner.total_pkts.saturating_add(granted);
            inner.sec_window_pkts = inner.sec_window_pkts.saturating_add(granted);
            if inner.sec_window_pkts > inner.peak_pps {
                inner.peak_pps = inner.sec_window_pkts;
            }
        }
        if granted < n {
            inner.capped = true;
        }
        granted
    }

    /// 为已通过校验的对端响应包申请立即 Ack 连发配额：
    /// 同时受 `max_total_pkts` 与每秒反应式 PPS 封顶（`config.max_pps() + REACTIVE_ACK_HEADROOM`）约束，
    /// 既防止主动探测占满每秒配额后饿死收尾握手，也杜绝反应式回包在 1ms 内打穿 `light_reprobe` PPS 上限。
    #[cfg(test)]
    pub(super) fn try_take_reactive_ack_packets(&self, n: u32, now: Instant) -> u32 {
        self.try_take_reactive_ack_packets_capped(n, u32::MAX, u32::MAX, now)
    }

    /// 当本地内核直接拒绝发包（如无 IPv6 路由导致的 `ENETUNREACH` / `EHOSTUNREACH` / `EHOSTDOWN`）且报文未离开网卡时，
    /// 按原 [`PacketLease`] 精确退回刚预扣的 1 个包配额：仅在同 1 秒滑窗代次内扣减 `sec_window_pkts`，且令牌严格封顶在原 `burst_cap`。
    pub(super) fn refund_failed_packet(&self, lease: PacketLease) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.total_pkts = inner.total_pkts.saturating_sub(1);
        if inner.sec_window_epoch == lease.sec_window_epoch {
            inner.sec_window_pkts = inner.sec_window_pkts.saturating_sub(1);
        }
        inner.tokens = (inner.tokens + 1.0).min(lease.burst_cap);
    }

    /// 跨轨原子预留最多 `want` 个辅助 UDP 套接字，严格受 `min(phase_max_aux, config.max_aux_sockets)` 约束。
    pub fn try_reserve_aux_sockets(&self, want: usize, phase_max_aux: usize) -> usize {
        if want == 0 {
            return 0;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let effective_cap = phase_max_aux.min(self.config.max_aux_sockets);
        let available = effective_cap.saturating_sub(inner.aux_reserved);
        let granted = want.min(available);
        inner.aux_reserved = inner.aux_reserved.saturating_add(granted);
        if granted < want {
            inner.capped = true;
        }
        granted
    }

    /// 归还未能成功绑定/创建（如 `EMFILE` 或中途取消）的辅助套接字预留槽位，防共享配额泄漏。
    pub(super) fn release_aux_sockets(&self, unused: usize) {
        if unused == 0 {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.aux_reserved = inner.aux_reserved.saturating_sub(unused);
    }

    /// 返回当前已消费的总 UDP 包数。
    pub fn total_packets_taken(&self) -> u32 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .total_pkts
    }

    /// 返回当前已预留的总辅助套接字数。
    pub fn total_aux_reserved(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .aux_reserved
    }

    /// 返回观测到的 1 秒窗口峰值发包速率（包/秒）。
    pub fn peak_pps(&self) -> u32 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .peak_pps
    }

    /// 返回是否曾触发过预算限流或上限截断。
    pub fn was_capped(&self) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).capped
    }
}

static GLOBAL_PEER_PUNCH_COOLDOWN: OnceLock<PeerPunchCooldown> = OnceLock::new();

/// 进程级有界对端打洞冷却器（同一 `peer_device_id` 在冷却窗口内跨会话快速重连自动降级为 `phase1_only`；
/// 同一 `session_id` 的双轨并发打洞不互相降级）。
#[derive(Debug)]
pub struct PeerPunchCooldown {
    cooldown: Duration,
    max_entries: usize,
    last_full_punch_by_peer: Mutex<HashMap<String, (Instant, Option<String>)>>,
}

impl PeerPunchCooldown {
    /// 创建自定义冷却时长与容量上限的冷却器（支持离线确定性测试）。
    pub fn new(cooldown: Duration, max_entries: usize) -> Self {
        Self {
            cooldown,
            max_entries: max_entries.max(1),
            last_full_punch_by_peer: Mutex::new(HashMap::new()),
        }
    }

    /// 获取进程级全局默认冷却器（5 秒冷却窗口，最多缓存 256 个对端设备）。
    pub fn global() -> &'static Self {
        GLOBAL_PEER_PUNCH_COOLDOWN
            .get_or_init(|| Self::new(PEER_PUNCH_COOLDOWN, MAX_PEER_COOLDOWN_ENTRIES))
    }

    /// 检查 `peer_device_id` 在指定 `session_id` 下是否处于冷却期内：
    /// - 若未在冷却期内则记录 `(now, session_id)` 并返回 `false`；
    /// - 若处于冷却期内但与记录的 `session_id` 相同（同会话双轨 Track A/B），返回 `false` 不降级；
    /// - 若处于冷却期内且为不同会话（或未提供 `session_id`），返回 `true`（调用方应降级至 [`PunchBudgetConfig::phase1_only`]）。
    pub fn check_and_record_for_session(
        &self,
        peer_device_id: &str,
        session_id: Option<&str>,
        now: Instant,
    ) -> bool {
        let key = peer_device_id.trim();
        if key.is_empty() {
            return false;
        }
        let sid = session_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let mut map = self
            .last_full_punch_by_peer
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some((prev_ts, prev_sid)) = map.get(key) {
            if now.saturating_duration_since(*prev_ts) < self.cooldown {
                if sid.is_some() && prev_sid.as_ref() == sid.as_ref() {
                    return false;
                }
                return true;
            }
            map.insert(key.to_string(), (now, sid));
            return false;
        }
        if map.len() >= self.max_entries {
            map.retain(|_, (ts, _)| now.saturating_duration_since(*ts) < self.cooldown);
            if map.len() >= self.max_entries {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, (ts, _))| *ts)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_key);
                }
            }
        }
        map.insert(key.to_string(), (now, sid));
        false
    }

    /// 检查 `peer_device_id` 是否处于冷却期内（不区分 `session_id` 的便捷包装）。
    pub fn check_and_record(&self, peer_device_id: &str, now: Instant) -> bool {
        self.check_and_record_for_session(peer_device_id, None, now)
    }

    /// 结合冷却状态与 `session_id` 为本次对端打洞选择生效的 [`PunchBudgetConfig`]。
    pub fn select_budget_for_peer_session(
        &self,
        peer_device_id: Option<&str>,
        session_id: Option<&str>,
        base: PunchBudgetConfig,
        now: Instant,
    ) -> PunchBudgetConfig {
        if let Some(peer_id) = peer_device_id {
            if self.check_and_record_for_session(peer_id, session_id, now) {
                return PunchBudgetConfig::phase1_only();
            }
        }
        base
    }

    /// 结合冷却状态为本次对端打洞选择生效的 [`PunchBudgetConfig`]（不区分 `session_id` 的便捷包装）。
    pub fn select_budget_for_peer(
        &self,
        peer_device_id: Option<&str>,
        base: PunchBudgetConfig,
        now: Instant,
    ) -> PunchBudgetConfig {
        self.select_budget_for_peer_session(peer_device_id, None, base, now)
    }

    /// 返回当前冷却表已缓存的对端条目数。
    pub fn len(&self) -> usize {
        self.last_full_punch_by_peer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// 返回当前冷却表是否为空。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// 单次 UDP 打洞过程的结构化遥测快照（栈上分配，零热路径额外分配）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PunchTelemetry {
    /// 累计发送的 UDP 报文数（探测 + 确认）。
    pub tx_pkts: u32,
    /// 观测到的 1 秒窗口峰值发包速率（包/秒）。
    pub tx_peak_pps: u32,
    /// 本次打洞启用的辅助套接字总数。
    pub aux_used: usize,
    /// 收到并通过校验的对端 Probe 报文数。
    pub rx_req: u32,
    /// 收到并通过校验的对端 Ack 报文数。
    pub rx_ack: u32,
    /// 收到 `RCP2 v2` HMAC 校验失败的报文数。
    pub rx_bad_hmac: u32,
    /// 收到会话哈希不匹配的 `RCP2` 报文数。
    pub rx_bad_sess: u32,
    /// 收到角色不匹配或非法角色的 `RCP2` 报文数。
    pub rx_bad_role: u32,
    /// 收到 `echo_nonce` 不匹配的 `RCP2 v2` 报文数。
    pub rx_bad_nonce: u32,
    /// 入站报文来源地址采样（规范化去重，最多保留 4 条）。
    pub rx_from_sample: Vec<SocketAddr>,
    /// 观测到的 `ConnectionRefused` / `ConnectionReset` 系统错误数。
    pub os_err_conn_refused: u32,
    /// 观测到的 `EHOSTUNREACH` / `ENETUNREACH` 系统错误数。
    pub os_err_host_unreach: u32,
    /// 观测到的 `PermissionDenied` 系统错误数。
    pub os_err_perm: u32,
    /// 是否触发过反风暴速率/总量/辅 socket 上限截断。
    pub budget_capped: bool,
    /// 是否因全部活跃直连目标均被本机内核硬不可达熔断且无扫描/辅口可发包而提前中止。
    pub all_unreach: bool,
    /// 最高到达的打洞阶段（`"p1"` / `"p2a"` / `"p2b"`）。
    pub phase_reached: &'static str,
    /// 期望复用的本地 UDP 端口（0 表示未指定）。
    pub want_port: u16,
    /// 实际绑定的本地 UDP 端口。
    pub actual_port: u16,
    /// 是否成功持有本地端口租约。
    pub lease_held: bool,
}

impl Default for PunchTelemetry {
    fn default() -> Self {
        Self {
            tx_pkts: 0,
            tx_peak_pps: 0,
            aux_used: 0,
            rx_req: 0,
            rx_ack: 0,
            rx_bad_hmac: 0,
            rx_bad_sess: 0,
            rx_bad_role: 0,
            rx_bad_nonce: 0,
            rx_from_sample: Vec::new(),
            os_err_conn_refused: 0,
            os_err_host_unreach: 0,
            os_err_perm: 0,
            budget_capped: false,
            all_unreach: false,
            phase_reached: "p1",
            want_port: 0,
            actual_port: 0,
            lease_held: false,
        }
    }
}

#[cfg(any(
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
fn is_net_unreach_errno(code: i32) -> bool {
    // BSD / macOS / iOS: ENETDOWN=50, ENETUNREACH=51
    matches!(code, 50 | 51)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn is_net_unreach_errno(code: i32) -> bool {
    // Linux / Android: ENETDOWN=100, ENETUNREACH=101
    matches!(code, 100 | 101)
}

#[cfg(windows)]
fn is_net_unreach_errno(code: i32) -> bool {
    // Windows: WSAENETDOWN=10050, WSAENETUNREACH=10051
    matches!(code, 10050 | 10051)
}

#[cfg(not(any(
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "linux",
    target_os = "android",
    windows
)))]
fn is_net_unreach_errno(code: i32) -> bool {
    matches!(code, 50 | 51 | 100 | 101)
}

#[cfg(any(
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
fn is_host_or_net_unreach_errno(code: i32) -> bool {
    // BSD / macOS / iOS: ENETDOWN=50, ENETUNREACH=51, EHOSTDOWN=64, EHOSTUNREACH=65
    matches!(code, 50 | 51 | 64 | 65)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn is_host_or_net_unreach_errno(code: i32) -> bool {
    // Linux / Android: ENETDOWN=100, ENETUNREACH=101, EHOSTDOWN=112, EHOSTUNREACH=113
    matches!(code, 100 | 101 | 112 | 113)
}

#[cfg(windows)]
fn is_host_or_net_unreach_errno(code: i32) -> bool {
    // Windows: WSAENETDOWN=10050, WSAENETUNREACH=10051, WSAEHOSTDOWN=10064, WSAEHOSTUNREACH=10065
    matches!(code, 10050 | 10051 | 10064 | 10065)
}

#[cfg(not(any(
    target_vendor = "apple",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "linux",
    target_os = "android",
    windows
)))]
fn is_host_or_net_unreach_errno(code: i32) -> bool {
    matches!(code, 50 | 51 | 64 | 65 | 100 | 101 | 112 | 113)
}

/// 判断 `send_to` 错误是否属于「本机网络不可达」（如纯 IPv4 主机向公网 IPv6 发包返回 `ENETUNREACH`/`ENETDOWN`），
/// 该类目标可立即按 IP 熔断移除而无需等待二次重试。
pub(super) fn is_immediate_net_unreachable_error(err: &io::Error) -> bool {
    err.raw_os_error().is_some_and(is_net_unreach_errno)
}

/// 判断 `send_to` 错误是否属于 L3 主机/网络硬不可达（按 `IpAddr` 级剪枝，而非仅单端口）。
pub(super) fn is_l3_host_or_net_unreachable_error(err: &io::Error) -> bool {
    err.raw_os_error().is_some_and(is_host_or_net_unreach_errno)
}

/// 判断 `send_to` 错误是否属于本机内核直接拒绝发包的硬不可达错误（报文未离网卡，应退回预算并计入目标熔断）。
pub(super) fn is_hard_send_unreachable_error(err: &io::Error) -> bool {
    if err.kind() == ErrorKind::AddrNotAvailable {
        return true;
    }
    err.raw_os_error().is_some_and(is_host_or_net_unreach_errno)
}

impl PunchTelemetry {
    /// 记录一个入站源地址采样（规范化去重，上限 4 条）。
    pub fn record_rx_from(&mut self, addr: SocketAddr) {
        let canon = canonicalize_socket_addr(addr);
        if self.rx_from_sample.len() < MAX_RX_FROM_SAMPLES && !self.rx_from_sample.contains(&canon)
        {
            self.rx_from_sample.push(canon);
        }
    }

    /// 分类累加 UDP 发送/接收过程中观测到的操作系统错误。
    pub fn record_os_error(&mut self, err: &io::Error) {
        match err.kind() {
            ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset => {
                self.os_err_conn_refused = self.os_err_conn_refused.saturating_add(1);
            }
            ErrorKind::PermissionDenied => {
                self.os_err_perm = self.os_err_perm.saturating_add(1);
            }
            _ => {
                if err.raw_os_error().is_some_and(is_host_or_net_unreach_errno) {
                    self.os_err_host_unreach = self.os_err_host_unreach.saturating_add(1);
                }
            }
        }
    }

    /// 结合本次遥测计数器与中止上下文自动推导结构化 [`P2pFailCause`] 归因。
    pub fn derive_fail_cause(
        &self,
        succeeded: bool,
        cancelled: bool,
        tun_hijack_suspected: bool,
    ) -> P2pFailCause {
        if succeeded {
            return P2pFailCause::Ok;
        }
        if cancelled {
            return P2pFailCause::CancelledByUser;
        }
        if tun_hijack_suspected {
            return P2pFailCause::TunHijackSuspected;
        }
        if self.rx_req > 0 && self.rx_ack == 0 {
            return P2pFailCause::OneWayRxOnly;
        }
        if self.rx_bad_hmac > 0
            || self.rx_bad_sess > 0
            || self.rx_bad_role > 0
            || self.rx_bad_nonce > 0
        {
            return P2pFailCause::AuthOrSessionMismatch;
        }
        if self.want_port != 0 && (self.actual_port != self.want_port || !self.lease_held) {
            return P2pFailCause::PortLeaseMismatch;
        }
        if self.os_err_perm > 0 {
            return P2pFailCause::UdpBlockedSelf;
        }
        P2pFailCause::NoRxBlackhole
    }
}
