use std::collections::VecDeque;

use crate::codec_selector::CodecSelectionPref;

use super::{
    EncodedStillTile, StillRefineConfig, MAX_BANDWIDTH_SHARE_PCT, MAX_PENDING_STILL_TILES,
    MIN_BANDWIDTH_SHARE_PCT,
};

// ─────────────────────────────────────────────────────────────────
// 3. Pacing 限速与输入优先抢占控制器 StillRefinePacer（修正 #5）
// ─────────────────────────────────────────────────────────────────

/// 静止补帧暂停原因（用于诊断观测）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StillRefinePauseReason {
    /// 运行期开关已关闭。
    Disabled,
    /// 对端或本端未声明支持静帧细化能力。
    UnsupportedByPeer,
    /// 用户选择了「极速低延迟」模式。
    UltraLowLatencyMode,
    /// 弱网门控：估算可用带宽低于 `min_bandwidth_bps`（默认 2 Mbps）。
    LowBandwidth,
    /// 弱网门控：丢包率达到或超过 `max_loss_rate`（默认 1%）。
    HighPacketLoss,
}

#[derive(Debug, Clone)]
struct QueuedStillTile {
    cancel_generation: u64,
    tile: EncodedStillTile,
}

/// 静止无损补帧令牌桶限速与输入优先抢占控制器（保“起手第一帧”零卡顿）。
#[derive(Debug, Clone)]
pub struct StillRefinePacer {
    config: StillRefineConfig,
    enabled: bool,
    peer_supported: bool,
    pref: CodecSelectionPref,
    estimated_bandwidth_bps: u32,
    loss_rate: f32,
    tokens: usize,
    last_refill_ms: Option<u64>,
    cancel_generation: u64,
    preempt_count: u64,
    pending: VecDeque<QueuedStillTile>,
}

impl StillRefinePacer {
    /// 以默认配置构造限速控制器。
    pub fn new(config: StillRefineConfig) -> Self {
        Self {
            config,
            enabled: true,
            peer_supported: true,
            pref: CodecSelectionPref::Auto,
            estimated_bandwidth_bps: 14_000_000,
            loss_rate: 0.0,
            tokens: 0,
            last_refill_ms: None,
            cancel_generation: 0,
            preempt_count: 0,
            pending: VecDeque::new(),
        }
    }

    /// 返回当前生效配置。
    pub fn config(&self) -> &StillRefineConfig {
        &self.config
    }

    /// 当前抢占取消代次（每次输入事件或运动检测立即递增）。
    pub fn cancel_generation(&self) -> u64 {
        self.cancel_generation
    }

    /// 累计抢占取消次数。
    pub fn preempt_count(&self) -> u64 {
        self.preempt_count
    }

    /// 当前待发队列中的 Tile 数量。
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// 待发队列当前剩余可入队容量。
    pub fn remaining_capacity(&self) -> usize {
        MAX_PENDING_STILL_TILES.saturating_sub(self.pending.len())
    }

    /// 当前可用令牌字节数（诊断/测试用）。
    pub fn available_tokens(&self) -> usize {
        self.tokens
    }

    /// 设置运行期启停开关；关闭时立即清空待发队列并递增 `cancel_generation`。
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        if !enabled {
            self.preempt_and_clear();
        }
    }

    /// 设置双端协商能力是否支持静帧细化；不支持时立即清空待发队列。
    pub fn set_peer_supported(&mut self, supported: bool) {
        self.peer_supported = supported;
        if !supported {
            self.preempt_and_clear();
        }
    }

    /// 更新用户编解码/画质偏好模式；切入「极速低延迟」时立即暂停并清空待发队列。
    pub fn set_codec_pref(&mut self, pref: CodecSelectionPref) {
        self.pref = pref;
        if matches!(pref, CodecSelectionPref::UltraLowLatency) {
            self.preempt_and_clear();
        }
    }

    /// 更新实时链路状态（估算带宽 bps 与丢包率 `0.0..=1.0`）；触发弱网门控时清空待发队列。
    pub fn update_network(&mut self, estimated_bandwidth_bps: u32, loss_rate: f32) {
        self.estimated_bandwidth_bps = estimated_bandwidth_bps;
        self.loss_rate = loss_rate;
        if self.pause_reason().is_some() {
            self.pending.clear();
            self.tokens = 0;
            self.last_refill_ms = None;
        }
    }

    /// 返回当前暂停原因；返回 `None` 表示允许按令牌桶速率发送静止无损补帧。
    pub fn pause_reason(&self) -> Option<StillRefinePauseReason> {
        if !self.enabled {
            return Some(StillRefinePauseReason::Disabled);
        }
        if !self.peer_supported {
            return Some(StillRefinePauseReason::UnsupportedByPeer);
        }
        if matches!(self.pref, CodecSelectionPref::UltraLowLatency) {
            return Some(StillRefinePauseReason::UltraLowLatencyMode);
        }
        if !self.loss_rate.is_finite() || self.loss_rate >= self.config.max_loss_rate {
            return Some(StillRefinePauseReason::HighPacketLoss);
        }
        if self.estimated_bandwidth_bps < self.config.min_bandwidth_bps {
            return Some(StillRefinePauseReason::LowBandwidth);
        }
        None
    }

    /// 当前是否允许发送补帧（无弱网/开关/模式暂停）。
    pub fn can_send(&self) -> bool {
        self.pause_reason().is_none()
    }

    /// 计算当前有效令牌填充速率（字节/秒）：估算可用带宽的 10%–30%（默认 15%）且不超过硬上限。
    pub fn effective_rate_bytes_per_sec(&self) -> usize {
        if !self.can_send() {
            return 0;
        }
        let share = u64::from(
            self.config
                .bandwidth_share_pct
                .clamp(MIN_BANDWIDTH_SHARE_PCT, MAX_BANDWIDTH_SHARE_PCT),
        );
        let bw_bytes_per_sec = u64::from(self.estimated_bandwidth_bps) / 8;
        let scaled = bw_bytes_per_sec.saturating_mul(share) / 100;
        usize::try_from(scaled)
            .unwrap_or(usize::MAX)
            .min(self.config.hard_max_bytes_per_sec)
    }

    fn burst_cap_bytes(&self) -> usize {
        let rate = self.effective_rate_bytes_per_sec();
        let min_one_tile = self.config.max_tile_payload_bytes;
        let dynamic_cap = (rate / 10).max(min_one_tile);
        dynamic_cap.min(self.config.hard_max_burst_bytes.max(min_one_tile))
    }

    fn refill(&mut self, now_ms: u64) {
        if !self.can_send() {
            self.tokens = 0;
            self.last_refill_ms = Some(now_ms);
            return;
        }
        let Some(prev_ms) = self.last_refill_ms else {
            self.last_refill_ms = Some(now_ms);
            return;
        };
        let elapsed_ms = now_ms.saturating_sub(prev_ms);
        if elapsed_ms == 0 {
            return;
        }
        self.last_refill_ms = Some(now_ms);
        let rate = self.effective_rate_bytes_per_sec() as u128;
        let added = rate.saturating_mul(u128::from(elapsed_ms)) / 1000;
        let cap = self.burst_cap_bytes();
        let next = (self.tokens as u128).saturating_add(added);
        self.tokens = usize::try_from(next).unwrap_or(cap).min(cap);
    }

    fn preempt_and_clear(&mut self) {
        self.pending.clear();
        self.cancel_generation = self.cancel_generation.wrapping_add(1);
        self.tokens = 0;
        self.last_refill_ms = None;
        self.preempt_count = self.preempt_count.saturating_add(1);
    }

    /// 收到任意用户输入事件：毫秒级立即清空全部待发补帧并递增 `cancel_generation`（修正 #5）。
    pub fn on_input_event(&mut self) {
        self.preempt_and_clear();
    }

    /// 检测到新动态视频帧/画面运动：立即清空全部待发补帧并递增 `cancel_generation`（修正 #5）。
    pub fn on_motion_detected(&mut self) {
        self.preempt_and_clear();
    }

    /// 将已编码 Tile 加入待发队列（强制校验单载荷 `<= max_tile_payload_bytes` 与队列有界上限）。
    ///
    /// 队列满载（`MAX_PENDING_STILL_TILES`）时拒绝尾部低优先级 Tile（返回 `false`），
    /// 绝不 `pop_front()` 淘汰队首的光标/屏幕中心最高优先级 Tile。
    pub fn enqueue(&mut self, tile: EncodedStillTile) -> bool {
        if !self.can_send() {
            return false;
        }
        if tile.encoded_bytes.is_empty()
            || tile.encoded_bytes.len() > self.config.max_tile_payload_bytes
        {
            return false;
        }
        if self.pending.len() >= MAX_PENDING_STILL_TILES {
            return false;
        }
        self.pending.push_back(QueuedStillTile {
            cancel_generation: self.cancel_generation,
            tile,
        });
        true
    }

    /// 在 `now_ms` 时刻按令牌桶预算取出最多 1 片允许立即发送的 Tile；预算不足或处于暂停态返回 `None`。
    pub fn poll_send(&mut self, now_ms: u64) -> Option<EncodedStillTile> {
        self.refill(now_ms);
        if !self.can_send() {
            return None;
        }
        while let Some(front) = self.pending.front() {
            if front.cancel_generation != self.cancel_generation
                || front.tile.encoded_bytes.len() > self.config.max_tile_payload_bytes
            {
                self.pending.pop_front();
                continue;
            }
            let cost = front.tile.encoded_bytes.len();
            if self.tokens < cost {
                return None;
            }
            self.tokens -= cost;
            return self.pending.pop_front().map(|q| q.tile);
        }
        None
    }
}
